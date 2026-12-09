# xmip-core-authenticate-caching-sha2-password

Authenticate by `caching_sha2_password`, MySQL's default login plugin since 8.0, both sides: the scramble, the password in full under TLS or sealed to the server's RSA key, and a far end's cache, claims and checks. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

The computation is the mechanism's own module's (the owner, 2026-12-04: *Each authentication should be in its module aka repo*). The MySQL and MariaDB transports keep the protocol's packets each step travels in, through xmip-core-library-mariadb, and bring the presenter into `xmip-service` (`authenticate-caching-sha2-password`). The inward side serves the System Tests' far ends.

Both directions:

- **The client** answers the greeting's nonce with the scramble (`scramble`), `SHA256(password) XOR SHA256(SHA256(SHA256(password)) + nonce)`. After that, `answer` says what it sends for each step the server asks:
  - nothing after `FAST_AUTH_SUCCESS`;
  - the password in full, NUL ended, after `PERFORM_FULL_AUTHENTICATION` under TLS;
  - a request for the server's key (`REQUEST_PUBLIC_KEY`) in the clear;
  - the password masked with the nonce and sealed to that key with OAEP over SHA-1, as MySQL pads (`seal`).
    `CachingSha2Presenter` presents a `password` identity this way in the plugin's form (`Frame::Plugin`, `caching_sha2_password`) through `authenticate::present`. It never sends the password as it is on a clear channel.
- **The server** keeps an account cache (`Cache`), empty until a full login of the account passed the gates. The cache holds `SHA256(SHA256(password))` (`held`), never the password, and the scramble alone proves it after that (`proves`). `CachingSha2Inward` steps a client through `authenticate::admit`:
  - a scramble the cache holds the account for is this mechanism's claim, the nonce and the scramble its proof, which `CachingSha2Authenticator` checks against the same cache; `FAST_AUTH_SUCCESS` goes back once the gates passed it;
  - otherwise it asks for `PERFORM_FULL_AUTHENTICATION`; the password arrives as it is under TLS, or sealed to the server's key in the clear, the key sent first where the client asks;
  - the password is a `password` claim, which the gates ask the store about as every password is asked, and the account is cached once they passed it;
  - an empty answer is an account without a password.

  It holds one RSA key per process (`ServerKey`), made before a client can reach it (`ServerKey::ready`). It sends the public half to a client that asks and opens what the client sealed to it (`ServerKey::open`). Every check compares in constant time.
- **The mechanism** (`mechanism()`) is declared here, by the module that implements it: `caching-sha2-password`, a shared secret at the transport layer that authenticates.

A key asked for in the clear can be swapped on the way by whoever could read the password otherwise. TLS is the answer to that, as MySQL's own `--get-server-public-key` documents.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
