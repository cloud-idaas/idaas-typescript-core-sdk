# Human federation for local development

Select `HUMAN` + `OIDC` + `COMPUTER`. `humanAuthenticateClientId` identifies the public device-authorization client (omitted: `iap_developer`; explicit blank is invalid). The SDK requests `openid offline_access` for that human session. Top-level `clientId` and `scope`, together with `authnConfiguration.applicationFederatedCredentialName`, identify the target application, its granted PAM permissions and its federation rule. The human Access Token becomes the OIDC `client_assertion` for `client_credentials`; these two scopes and clients must remain separate.

Configure HTTPS token, device and Developer API endpoints. Use an authorization server shared by the human login client and target application. The target application's federation rule must trust the human login and restrict the allowed users. Existing CLIENT authentication remains available. Complete the terminal's verification prompt in your browser. The SDK prefers `verification_uri_complete` when present. The SDK gives each device request and poll the remaining budget until the earlier of device expiration or 180 seconds from the initial request. It discards responses that arrive after that deadline. Polling defaults to five seconds and adds five seconds on `slow_down`. Denial and non-retryable failures propagate.

Use the factory to acquire the human session automatically. Direct callers of `IDaaSMachineCredentialProvider` must supply an `oidcTokenProvider` for HUMAN configurations. When stdout is redirected, configure `humanSession.userCodeHandler` on the factory (or `userCodeHandler` on the standalone human provider). The handler's signal aborts when the device flow ends so the host can dismiss the prompt.

The SDK retains an omitted Refresh Token. After `invalid_grant` it briefly waits for a concurrent refresh to update the private cache for the same device login. It retries a newer Refresh Token at most once. An unrecoverable grant requires a new login. A transient refresh error follows the configured failure policy, including on restart. An explicit target federation or scope denial invalidates the cached target token for that scope.

Set `CLOUD_IDAAS_HUMAN_CREDENTIAL_CACHE_PATH` to a file outside your repository in an owner-only directory (POSIX 0700 directory, 0600 file). Standalone providers also need a nonblank `idaasInstanceId` for disk caching. Without it, or when private storage is unavailable, the session stays in memory. Unbound legacy files require a fresh login; remove obsolete files and revoke the old session if others could read them.

Do not log tokens, assertions, Refresh Tokens, STS credentials or third-party response bodies. Verification links and short user codes belong only in the user's interactive terminal or UI. The example performs one GetCallerIdentity call using the freshly issued STS snapshot; applications needing repeated cloud calls should use the Akless adapter's dynamic credential interface.

Keep the Node.js event loop responsive. An asynchronous prompt can stay open while the SDK polls. Observe the supplied abort signal to dismiss it after success, failure, timeout or shutdown.

## Setup

Human federation requires Core `0.1.1-beta.0` or later. Install that version with `npm install @cloud-idaas/core-sdk@0.1.1-beta.0`, or install the candidate archive before publication. The example also requires a compatible `@cloud-idaas/akless-alibabacloud-adapter`, `@alicloud/openapi-client`, and `@alicloud/sts20150401` in your application.

Copy [the configuration example](../examples/human-federation.example.json) outside the repository and replace the placeholder instance, clients, endpoints, federation name and scope with the values granted by your administrator. Set `CLOUD_IDAAS_CONFIG_PATH` to that external file.

Set `ALIBABA_CLOUD_ROLE_ARN` to the permitted role and `ALIBABA_CLOUD_STS_ENDPOINT` to your regional STS hostname (without a scheme). Run [the example](../examples/human-federation.cjs):

```sh
node node_modules/@cloud-idaas/core-sdk/examples/human-federation.cjs
```

The example compares the caller's assumed-role ARN with the configured RAM role. It prints a fixed success or failure message without exposing credentials.
