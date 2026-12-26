use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ui::Principal;

/// OIDC client configuration. The client secret is configuration,
/// never recorded in the repo.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// Issuer base URL, e.g. `https://idp.example.com`.
    pub issuer: String,
    /// Client identifier registered with the provider.
    pub client_id: String,
    /// Redirect URI registered with the provider.
    pub redirect_uri: String,
    /// ACR value requesting fresh two-factor authentication, when
    /// the provider supports one (provider-specific string).
    pub two_factor_acr: Option<String>,
}

/// One in-flight authorization request.
#[derive(Clone, Debug)]
pub struct AuthRequest {
    /// CSRF state value to compare on callback.
    pub state: String,
    /// Nonce to compare in the ID token.
    pub nonce: String,
    /// PKCE code verifier, sent only to the token endpoint.
    pub code_verifier: String,
    /// Authorization URL to redirect the browser to.
    pub authorize_url: String,
    /// Validated internal UI path to return to after callback,
    /// when the login was started from a UI page (#430).
    pub return_to: Option<String>,
}

/// Validate a post-login return path: internal UI paths only,
/// so a crafted login link cannot open-redirect the approver
/// off-site after callback (#430). Only `/ui/` followed by
/// path-safe characters is accepted; scheme, authority,
/// backslash, query, and fragment forms all fail.
#[must_use]
pub fn validated_return_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/ui/")?;
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        || rest.contains("..")
    {
        return None;
    }
    Some(path.to_owned())
}

/// Client type `CoreClient::from_provider_metadata` returns, with
/// the authorization endpoint set by discovery.
/// Overall bound for one provider HTTP request (discovery,
/// token exchange, or JWKS): long enough for a slow provider,
/// short enough that a silent endpoint cannot hold the blocking
/// login or callback task indefinitely.
pub const PROVIDER_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Provider HTTP client: redirects never followed, every request
/// bounded by [`PROVIDER_HTTP_TIMEOUT`] overall.
fn provider_http_client() -> openidconnect::ureq::Agent {
    provider_http_client_with_timeout(PROVIDER_HTTP_TIMEOUT)
}

fn provider_http_client_with_timeout(timeout: std::time::Duration) -> openidconnect::ureq::Agent {
    openidconnect::ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(timeout)
        .build()
}

/// How long discovered provider metadata (endpoints plus JWKS,
/// fetched together by `discover`) is reused before refetching.
/// Key rotation inside the window is handled by invalidating and
/// refetching once when ID-token verification fails, so the TTL
/// can be long enough that a login flood cannot amplify into
/// provider fetches.
pub const PROVIDER_METADATA_TTL: Duration = Duration::from_secs(3600);

/// Cached provider metadata with single-flight refresh (#553).
/// Login and callback used to run discovery (metadata + JWKS)
/// on every request, so an unauthenticated login flood amplified
/// into two provider fetches per hit. The mutex is held across
/// the fetch: concurrent callers on blocking threads wait for
/// the one in-flight fetch instead of each starting their own,
/// and the fetch itself is bounded by
/// [`PROVIDER_HTTP_TIMEOUT`].
#[derive(Default)]
pub struct ProviderMetadataCache {
    inner: Mutex<Option<(openidconnect::core::CoreProviderMetadata, Instant)>>,
}

impl ProviderMetadataCache {
    /// Cached metadata when fresh, otherwise one fetch through
    /// `fetch`, stored for [`PROVIDER_METADATA_TTL`]. A failed
    /// fetch stores nothing, so the next caller retries.
    ///
    /// # Errors
    ///
    /// Returns the fetch error string unchanged.
    pub fn get_or_fetch<F>(
        &self,
        now: Instant,
        fetch: F,
    ) -> Result<openidconnect::core::CoreProviderMetadata, String>
    where
        F: FnOnce() -> Result<openidconnect::core::CoreProviderMetadata, String>,
    {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "provider metadata cache poisoned".to_owned())?;
        if let Some((metadata, fetched_at)) = &*guard
            && now.duration_since(*fetched_at) < PROVIDER_METADATA_TTL
        {
            return Ok(metadata.clone());
        }
        let metadata = fetch()?;
        *guard = Some((metadata.clone(), now));
        Ok(metadata)
    }

    /// Drop the cached metadata so the next caller refetches.
    /// Used after an ID-token verification failure, which is how
    /// provider key rotation inside the TTL presents.
    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }
}

/// Provider metadata through the cache, discovering (metadata +
/// JWKS) only on a cold or expired cache.
fn cached_metadata(
    config: &OidcConfig,
    cache: &ProviderMetadataCache,
) -> Result<openidconnect::core::CoreProviderMetadata, String> {
    use openidconnect::IssuerUrl;
    use openidconnect::core::CoreProviderMetadata;

    cache.get_or_fetch(Instant::now(), || {
        let http_client = provider_http_client();
        CoreProviderMetadata::discover(
            &IssuerUrl::new(config.issuer.clone()).map_err(|err| err.to_string())?,
            &http_client,
        )
        .map_err(|err| err.to_string())
    })
}

type AuthorizeClient = openidconnect::core::CoreClient<
    openidconnect::EndpointSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointMaybeSet,
    openidconnect::EndpointMaybeSet,
>;

/// Discover provider metadata and build the authorization URL
/// through the `openidconnect` crate: the authorization endpoint
/// comes from discovery, and PKCE, state, and nonce come from the
/// library. Blocking; call on a blocking thread.
///
/// `fresh_second_factor` adds `prompt=login`, `acr_values`
/// requesting two-factor authentication, and `max_age` at the
/// sudo freshness window, for stale-sudo re-authentication
/// (#430). `return_to` must already be validated by
/// [`validated_return_path`].
///
/// # Errors
///
/// Returns an error string on discovery or configuration failure.
pub fn begin_auth(
    config: &OidcConfig,
    client_secret: &str,
    cache: &ProviderMetadataCache,
    fresh_second_factor: bool,
    return_to: Option<String>,
) -> Result<AuthRequest, String> {
    use openidconnect::core::CoreClient;
    use openidconnect::{ClientId, ClientSecret, RedirectUrl};

    let metadata = cached_metadata(config, cache)?;
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        Some(ClientSecret::new(client_secret.to_owned())),
    )
    .set_redirect_uri(
        RedirectUrl::new(config.redirect_uri.clone()).map_err(|err| err.to_string())?,
    );
    Ok(authorize_request(
        &client,
        config,
        fresh_second_factor,
        return_to,
    ))
}

/// Build one authorization request from a discovered client. The
/// library adds the `openid` scope; `profile` and `groups` are
/// added here. Split from discovery so the produced URL is
/// testable without a provider.
fn authorize_request(
    client: &AuthorizeClient,
    config: &OidcConfig,
    fresh_second_factor: bool,
    return_to: Option<String>,
) -> AuthRequest {
    use openidconnect::core::CoreAuthenticationFlow;
    use openidconnect::{CsrfToken, Nonce, PkceCodeChallenge, Scope};

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let mut request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".to_owned()))
        .add_scope(Scope::new("groups".to_owned()))
        .set_pkce_challenge(pkce_challenge);
    if fresh_second_factor {
        request =
            request
                .add_extra_param("prompt", "login")
                .set_max_age(std::time::Duration::from_secs(
                    u64::try_from(crate::ui::SUDO_FRESH_AUTH_SECS).unwrap_or(300),
                ));
        if let Some(acr) = &config.two_factor_acr {
            request = request.add_extra_param("acr_values", acr.as_str());
        }
    }
    let (url, csrf_token, nonce) = request.url();
    AuthRequest {
        state: csrf_token.secret().clone(),
        nonce: nonce.secret().clone(),
        code_verifier: pkce_verifier.secret().clone(),
        authorize_url: url.to_string(),
        return_to,
    }
}

/// Maximum live in-flight authorization requests. The login route
/// is unauthenticated, so without a cap a flood of login hits
/// inside one expiry window grows this map without bound; 256
/// concurrent logins is already generous for a single-approver UI,
/// and each entry is a few hundred bytes.
pub const MAX_PENDING_AUTHS: usize = 256;

/// In-flight authorization requests keyed by `state`, with expiry.
/// Callback consumes an entry exactly once. At most
/// [`MAX_PENDING_AUTHS`] live entries are held: inserting past the
/// cap evicts the oldest live entry instead of refusing the new
/// login (#553). Refusal let 64 unauthenticated login hits lock
/// the approver out for the whole expiry window; eviction means
/// a sustained flood can at worst evict an in-flight login the
/// approver then retries, never lock the route.
#[derive(Default)]
pub struct PendingAuths {
    entries: HashMap<String, (AuthRequest, i64, u64)>,
    next_seq: u64,
}

impl PendingAuths {
    /// Store one in-flight request, expiring after 10 minutes.
    /// Expired entries are pruned first, so the cap counts live
    /// entries only; at the cap the oldest live entry is evicted
    /// to make room. Re-inserting a state already held replaces
    /// it and never evicts.
    pub fn insert(&mut self, request: AuthRequest, now: i64) {
        self.entries
            .retain(|_, (_, expires_at, _)| *expires_at > now);
        if self.entries.len() >= MAX_PENDING_AUTHS
            && !self.entries.contains_key(&request.state)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, _, seq))| *seq)
                .map(|(state, _)| state.clone())
        {
            self.entries.remove(&oldest);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries
            .insert(request.state.clone(), (request, now + 600, seq));
    }

    /// Consume the request for `state` if present and unexpired.
    pub fn take(&mut self, state: &str, now: i64) -> Option<AuthRequest> {
        let (request, expires_at, _) = self.entries.remove(state)?;
        (expires_at > now).then_some(request)
    }
}

/// Provider-specific additional ID-token claims.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProviderClaims {
    /// Group memberships.
    pub groups: Option<Vec<String>>,
}

impl openidconnect::AdditionalClaims for ProviderClaims {}

/// Exchange an authorization code, verify the ID token against
/// provider JWKS through the `openidconnect` crate, and map claims
/// to a principal. Blocking; call on a blocking thread.
///
/// # Errors
///
/// Returns an error string on discovery, exchange, or verification
/// failure.
pub fn exchange_code(
    config: &OidcConfig,
    client_secret: &str,
    cache: &ProviderMetadataCache,
    pending: &AuthRequest,
    code: &str,
) -> Result<Principal, String> {
    use openidconnect::core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
        CoreJweContentEncryptionAlgorithm, CoreRevocableToken, CoreRevocationErrorResponse,
        CoreTokenIntrospectionResponse, CoreTokenType,
    };
    use openidconnect::{
        AuthorizationCode, Client, ClientId, ClientSecret, Nonce, PkceCodeVerifier, RedirectUrl,
        StandardErrorResponse,
    };

    type ProviderClient = Client<
        ProviderClaims,
        CoreAuthDisplay,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJsonWebKey,
        CoreAuthPrompt,
        StandardErrorResponse<CoreErrorResponseType>,
        openidconnect::StandardTokenResponse<
            openidconnect::IdTokenFields<
                ProviderClaims,
                openidconnect::EmptyExtraTokenFields,
                CoreGenderClaim,
                CoreJweContentEncryptionAlgorithm,
                openidconnect::core::CoreJwsSigningAlgorithm,
            >,
            CoreTokenType,
        >,
        CoreTokenIntrospectionResponse,
        CoreRevocableToken,
        CoreRevocationErrorResponse,
        openidconnect::EndpointSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointMaybeSet,
        openidconnect::EndpointMaybeSet,
    >;

    let http_client = provider_http_client();
    let redirect_uri =
        RedirectUrl::new(config.redirect_uri.clone()).map_err(|err| err.to_string())?;
    let build_client = |metadata| {
        ProviderClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(client_secret.to_owned())),
        )
        .set_redirect_uri(redirect_uri.clone())
    };
    let client = build_client(cached_metadata(config, cache)?);
    let token_response = client
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .map_err(|err| err.to_string())?
        .set_pkce_verifier(PkceCodeVerifier::new(pending.code_verifier.clone()))
        .request(&http_client)
        .map_err(|err| err.to_string())?;
    let id_token = token_response
        .extra_fields()
        .id_token()
        .cloned()
        .ok_or_else(|| "no id token".to_owned())?;
    // Verify against the cached JWKS; on failure invalidate and
    // refetch once, so provider key rotation inside the cache
    // TTL heals on the first affected login instead of locking
    // the approver out until expiry. Reaching this point already
    // required a consumed pending state and a successful code
    // exchange, so the refetch cannot be amplified by
    // unauthenticated hits.
    let nonce = Nonce::new(pending.nonce.clone());
    let claims = if let Ok(claims) = id_token.claims(&client.id_token_verifier(), &nonce) {
        claims.clone()
    } else {
        cache.invalidate();
        let fresh_client = build_client(cached_metadata(config, cache)?);
        id_token
            .claims(&fresh_client.id_token_verifier(), &nonce)
            .map_err(|err| err.to_string())?
            .clone()
    };
    let additional = claims.additional_claims();
    Ok(Principal {
        subject: claims.subject().to_string(),
        groups: additional
            .groups
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect(),
        auth_time: claims.auth_time().map_or(0, |time| time.timestamp()),
        // `amr` is a standard ID-token claim, so the
        // openidconnect crate captures it in the core claims,
        // not in additional claims.
        amr: claims
            .auth_method_refs()
            .as_ref()
            .map_or_default(|refs| refs.iter().map(|r| (**r).clone()).collect()),
        // `acr` is likewise a standard claim; sudo approval
        // enforces it when a two-factor value is configured.
        acr: claims
            .auth_context_ref()
            .as_ref()
            .map(|acr| acr.as_ref().to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example".to_owned(),
            client_id: "musecutor".to_owned(),
            redirect_uri: "https://musecutor.example/ui/callback".to_owned(),
            two_factor_acr: Some("urn:example:level:two_factor".to_owned()),
        }
    }

    /// Client built from a discovery document, as `begin_auth`
    /// builds it after fetching that document from the issuer.
    fn test_metadata() -> openidconnect::core::CoreProviderMetadata {
        serde_json::from_value(serde_json::json!({
            "issuer": "https://idp.example",
            "authorization_endpoint": "https://idp.example/oauth2/authorize",
            "token_endpoint": "https://idp.example/oauth2/token",
            "jwks_uri": "https://idp.example/oauth2/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }))
        .unwrap()
    }

    fn discovered_client() -> AuthorizeClient {
        use openidconnect::core::CoreClient;
        use openidconnect::{ClientId, ClientSecret, RedirectUrl};

        CoreClient::from_provider_metadata(
            test_metadata(),
            ClientId::new(config().client_id),
            Some(ClientSecret::new("test-secret".to_owned())),
        )
        .set_redirect_uri(RedirectUrl::new(config().redirect_uri).unwrap())
    }

    fn percent_decode(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' => {
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                    out.push(u8::from_str_radix(hex, 16).unwrap());
                    i += 3;
                }
                byte => {
                    out.push(byte);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn query_params(url: &str) -> HashMap<String, String> {
        let (_, query) = url.split_once('?').unwrap();
        query
            .split('&')
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap();
                (percent_decode(key), percent_decode(value))
            })
            .collect()
    }

    #[test]
    fn authorize_url_carries_pkce_state_and_nonce() {
        use base64ct::{Base64UrlUnpadded, Encoding};
        use sha2::{Digest, Sha256};

        let auth = authorize_request(
            &discovered_client(),
            &config(),
            true,
            Some("/ui/requests/req-1".to_owned()),
        );
        // The endpoint is the one from discovery, not a path
        // guessed from the issuer.
        assert!(
            auth.authorize_url
                .starts_with("https://idp.example/oauth2/authorize?")
        );
        let params = query_params(&auth.authorize_url);
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["client_id"], "musecutor");
        assert_eq!(
            params["redirect_uri"],
            "https://musecutor.example/ui/callback"
        );
        let mut scopes: Vec<&str> = params["scope"].split_whitespace().collect();
        scopes.sort_unstable();
        assert_eq!(scopes, ["groups", "openid", "profile"]);
        assert_ne!(auth.state, "");
        assert_eq!(params["state"], auth.state);
        assert_ne!(auth.nonce, "");
        assert_eq!(params["nonce"], auth.nonce);
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(
            params["code_challenge"],
            Base64UrlUnpadded::encode_string(&Sha256::digest(auth.code_verifier.as_bytes()))
        );
        assert!(!auth.authorize_url.contains(&auth.code_verifier));
        assert_eq!(params["prompt"], "login");
        assert_eq!(params["acr_values"], "urn:example:level:two_factor");
        assert_eq!(params["max_age"], "300");
        assert!(!params.contains_key("client_secret"));
        assert!(!auth.authorize_url.contains("test-secret"));
    }

    #[test]
    fn authorize_url_without_fresh_second_factor_omits_prompt_and_acr() {
        let client = discovered_client();
        let first = authorize_request(&client, &config(), false, None);
        let second = authorize_request(&client, &config(), false, None);
        let params = query_params(&first.authorize_url);
        assert!(!params.contains_key("prompt"));
        assert!(!params.contains_key("acr_values"));
        assert!(!params.contains_key("max_age"));
        assert_eq!(params["state"], first.state);
        assert_eq!(params["nonce"], first.nonce);
        // State, nonce, and the PKCE verifier are fresh per request.
        assert_ne!(first.state, second.state);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.code_verifier, second.code_verifier);
    }

    fn auth_request(state: &str) -> AuthRequest {
        AuthRequest {
            state: state.to_owned(),
            nonce: format!("nonce-{state}"),
            code_verifier: format!("verifier-{state}"),
            authorize_url: format!("https://idp.example/authorize?state={state}"),
            return_to: None,
        }
    }

    #[test]
    fn provider_http_client_times_out_on_a_silent_endpoint() {
        assert_eq!(PROVIDER_HTTP_TIMEOUT, std::time::Duration::from_secs(10));
        // A listener that accepts and never answers: the request
        // must fail at the bound instead of blocking forever.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let held = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(5));
        });
        let client = provider_http_client_with_timeout(std::time::Duration::from_millis(100));
        let started = std::time::Instant::now();
        let result = client.get(&format!("http://{addr}/")).call();
        assert!(result.is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        drop(held);
    }

    #[test]
    fn pending_auths_flood_evicts_oldest_and_never_locks_out_new_logins() {
        let now = 1_800_000_000;
        let mut pending = PendingAuths::default();
        // A flood fills the cap; the approver's login after it is
        // stored by evicting the oldest flood entry, not refused:
        // the route cannot be locked for the expiry window (#553).
        for index in 0..MAX_PENDING_AUTHS {
            pending.insert(auth_request(&format!("state-{index}")), now);
        }
        pending.insert(auth_request("state-approver"), now);
        assert!(pending.take("state-0", now).is_none(), "oldest evicted");
        let approver = pending.take("state-approver", now).unwrap();
        assert_eq!(approver.nonce, "nonce-state-approver");
        // Eviction is strictly oldest-first, one per insert past
        // the cap, and the map never exceeds the cap.
        pending.insert(auth_request("state-next"), now);
        pending.insert(auth_request("state-next-2"), now);
        assert!(pending.take("state-1", now).is_none());
        assert!(pending.take("state-2", now).is_some());
        // Re-inserting a held state replaces it and evicts nobody.
        for index in 0..MAX_PENDING_AUTHS {
            pending.insert(auth_request(&format!("state-{index}")), now);
        }
        pending.insert(auth_request("state-5"), now);
        assert!(pending.take("state-0", now).is_some());
    }

    #[test]
    fn pending_auths_cap_counts_live_entries_only() {
        let now = 1_800_000_000;
        let mut pending = PendingAuths::default();
        for index in 0..MAX_PENDING_AUTHS {
            pending.insert(auth_request(&format!("state-{index}")), now);
        }
        // At the 10-minute expiry boundary every entry is dead:
        // a fresh login evicts nobody live, and a stale callback
        // consumes nothing.
        assert!(pending.take("state-0", now + 600).is_none());
        pending.insert(auth_request("state-fresh"), now + 600);
        assert!(pending.take("state-fresh", now + 600).is_some());
    }

    #[test]
    fn metadata_cache_fetches_once_per_ttl_and_after_invalidate() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = ProviderMetadataCache::default();
        let fetches = AtomicUsize::new(0);
        let start = Instant::now();
        let fetch = |fetches: &AtomicUsize| {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(test_metadata())
        };
        cache.get_or_fetch(start, || fetch(&fetches)).unwrap();
        cache.get_or_fetch(start, || fetch(&fetches)).unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "warm cache refetches");
        cache
            .get_or_fetch(start + PROVIDER_METADATA_TTL, || fetch(&fetches))
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "expired cache reused");
        cache.invalidate();
        cache
            .get_or_fetch(start + PROVIDER_METADATA_TTL, || fetch(&fetches))
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 3, "invalidate ignored");
        // A failed fetch stores nothing: the next caller retries
        // instead of serving the failure for the TTL.
        cache.invalidate();
        assert!(
            cache
                .get_or_fetch(start, || Err("provider down".to_owned()))
                .is_err()
        );
        cache.get_or_fetch(start, || fetch(&fetches)).unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn metadata_cache_single_flights_concurrent_cold_fetches() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Concurrent login hits on a cold cache share one fetch:
        // the losers wait on the cache lock and then read the
        // stored metadata instead of fetching themselves (#553).
        let cache = std::sync::Arc::new(ProviderMetadataCache::default());
        let fetches = std::sync::Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let cache = std::sync::Arc::clone(&cache);
                let fetches = std::sync::Arc::clone(&fetches);
                std::thread::spawn(move || {
                    cache
                        .get_or_fetch(Instant::now(), || {
                            fetches.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(50));
                            Ok(test_metadata())
                        })
                        .unwrap();
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn return_path_accepts_internal_ui_paths_only() {
        assert_eq!(
            validated_return_path("/ui/requests/req-1").as_deref(),
            Some("/ui/requests/req-1")
        );
        assert_eq!(
            validated_return_path("/ui/pending").as_deref(),
            Some("/ui/pending")
        );
        for bad in [
            "https://evil.example/ui/pending",
            "//evil.example/ui/pending",
            "/ui/../admin",
            "/ui/pending?next=https://evil.example",
            "/ui/pending#frag",
            r"/ui\pending",
            "/other",
            "/ui/",
            "",
        ] {
            assert_eq!(validated_return_path(bad), None, "{bad}");
        }
    }
}
