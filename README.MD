# salesrender/plugin-component-access

Security component for the SalesRender plugin ecosystem. Provides JWT-based authentication, RSA public key management, plugin registration (HPT token storage), and token handling for both incoming and outgoing requests between plugins and the SalesRender backend.

## Installation

```bash
composer require salesrender/plugin-component-access
```

## Requirements

- **PHP** >= 8.4
- **Extensions:** `ext-json`
- **Dependencies:**

| Package | Version | Purpose |
|---|---|---|
| `lcobucci/jwt` | ^5.0 | JWT token parsing, creation, and verification |
| `league/uri` | ^7.0 | URI parsing for issuer validation |
| `salesrender/plugin-component-db` | ^1.0 | Database model layer (Model, SinglePluginModelInterface) |
| `salesrender/plugin-component-guzzle` | ^1.0 | HTTP client for public key fetching and special requests |
| `salesrender/plugin-component-info` | ^1.0 | Plugin type information for output tokens |

## Running tests

With `ext-pdo_sqlite` installed, run `composer install` and `vendor/bin/phpunit` in the package directory.
Tests use a temporary signing key and an in-memory SQLite database.

## Architecture Overview

This component handles three core security concerns:

1. **Registration** -- storing the HandshakePluginToken (HPT) received during plugin registration
2. **PublicKey** -- fetching and caching the backend RSA public key for JWT verification
3. **Token** -- verifying incoming JWTs (RS512) and creating outgoing JWTs (HS512)

### Authentication Flow

```
SR Backend                              Plugin
    |                                     |
    |-- JWT (RS512, contains HPT) ------->|
    |                                     |-- Verify JWT with PublicKey
    |                                     |-- Extract HPT from JWT
    |                                     |-- Store HPT in Registration model
    |                                     |
    |<-- JWT (HS512, signed with HPT) ----|
    |                                     |
    |-- JWT (RS512, GraphQL request) ---->|
    |                                     |-- Verify with PublicKey::verify()
    |                                     |-- Create GraphqlInputToken
    |                                     |-- Process request
    |                                     |-- Create output JWT (HS512 with HPT)
    |<-- Response with output token ------|
```

- **Incoming tokens** from the backend are signed with RS512 (RSA private key). The plugin verifies them using the public key downloaded from the backend.
- **Outgoing tokens** created by the plugin are signed with HS512 (HMAC), using the stored HPT as the secret.

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `LV_PLUGIN_SELF_URI` | Yes | The plugin's own URI. Used as the `aud` (audience) claim check during token verification |
| `LV_PLUGIN_COMPONENT_REGISTRATION_SCHEME` | No | URI scheme for issuer validation. Default: `https` |
| `LV_PLUGIN_COMPONENT_REGISTRATION_HOSTNAME` | No | Comma-separated list of allowed issuer hostnames. Defaults to `backend.salesrender.com`. |

By default, only `backend.salesrender.com` and its subdomains are allowed.
A custom list replaces the default. Each entry also allows its subdomains.
Whitespace around entries and empty entries are ignored.
An explicitly empty list rejects every issuer.

## API Reference

### Registration

**Namespace:** `SalesRender\Plugin\Components\Access\Registration\Registration`

Extends `Model`, implements `SinglePluginModelInterface`. Stores the HPT (HandshakePluginToken) received during the plugin registration handshake with the SR backend.

#### Methods

| Method | Returns | Description |
|---|---|---|
| `__construct(UnencryptedToken $token)` | | Verifies the JWT via `PublicKey::verify()`, extracts HPT, cluster URI, country, and currency from claims |
| `static find()` | `?Model` | Finds the Registration record for the current plugin reference (inherited from SinglePluginModelInterface) |
| `getRegisteredAt()` | `int` | Unix timestamp of when the plugin was registered |
| `getHPT()` | `string` | The HandshakePluginToken -- the shared secret used for HS512 signing |
| `getCountry()` | `string` | 2-character country code from the registration token |
| `getCurrency()` | `string` | 3-character currency code from the registration token |
| `getClusterUri()` | `string` | The backend cluster URI (issuer) for building API endpoint URLs |
| `getSpecialRequestToken(array $body, int $ttl)` | `UnencryptedToken` | Creates an HS512-signed JWT with body payload and TTL for server-to-server communication |
| `makeSpecialRequest(string $method, string $uri, array $body, int $ttl)` | `ResponseInterface` | Creates a signed JWT and sends an HTTP request to the given URI |
| `static schema()` | `array` | Database schema definition |

#### Database Schema

| Column | Type | Constraint |
|---|---|---|
| `registeredAt` | INT | NOT NULL |
| `HPT` | VARCHAR(512) | NOT NULL |
| `country` | CHAR(2) | NOT NULL |
| `currency` | CHAR(3) | NOT NULL |
| `clusterUri` | VARCHAR(512) | NOT NULL |

---

### PublicKey

**Namespace:** `SalesRender\Plugin\Components\Access\PublicKey\PublicKey`

Extends `Model`. Manages RSA public keys used to verify JWT tokens from the SR backend. Keys are identified by their MD5 hash (the `pkey` header in JWT tokens) and cached in the database after the first download.

#### Methods

| Method | Returns | Description |
|---|---|---|
| `protected __construct(string $publicKey)` | | Sets `id` to `md5($publicKey)`, stores key content |
| `protected getPublicKey()` | `InMemory` | Returns the `Lcobucci\JWT\Signer\Key\InMemory` instance |
| `static verify(UnencryptedToken $token)` | `bool` | Full token verification: audience, issuer scheme, issuer hostname, public key fetch/cache, RS512 signature |
| `static schema()` | `array` | Database schema definition |

#### Database Schema

| Column | Type | Constraint |
|---|---|---|
| `content` | TEXT | NOT NULL |

#### Verification Steps in `PublicKey::verify()`

1. **Audience check** -- the `aud` claim must match `$_ENV['LV_PLUGIN_SELF_URI']`
2. **Scheme check** -- the issuer (`iss`) URI scheme must match the configured scheme (default `https`)
3. **Hostname check** -- the issuer hostname must match one of the allowed hostnames (supports subdomain matching via regex)
4. **Key lookup** -- looks up a cached key by the `pkey` header hash; if not found, downloads from `{issuer_base}/pkey/{hash}`
5. **Signature verification** -- verifies the RS512 signature using the public key
6. **Key caching** -- saves the public key to the database if it was newly downloaded

---

### TokenVerificationException

**Namespace:** `SalesRender\Plugin\Components\Access\PublicKey\Exceptions\TokenVerificationException`

Extends `Exception`. Thrown by `PublicKey::verify()` with specific error codes:

| Code | Message | Meaning |
|---|---|---|
| 100 | Audience mismatched '{aud}' | Token's `aud` does not match `LV_PLUGIN_SELF_URI` |
| 200 | Issuer scheme is not '{scheme}' | Issuer URI uses the wrong scheme |
| 300 | Issuer hostname is not in '{hostnames}' | Issuer hostname not in the allowed list |
| 400 | Input token sign was not verified | RS512 signature verification failed |

---

### InputTokenInterface

**Namespace:** `SalesRender\Plugin\Components\Access\Token\InputTokenInterface`

Defines the contract for input token handlers.

| Method | Returns | Description |
|---|---|---|
| `__construct(string $token)` | | Parses and verifies the raw JWT string |
| `getId()` | `string` | JWT ID (`jti` claim) |
| `getCompanyId()` | `string` | Company ID (`cid` claim) |
| `getBackendUri()` | `string` | Backend URI (`iss` claim) |
| `getInputToken()` | `UnencryptedToken` | The parsed `Lcobucci\JWT\UnencryptedToken` instance |
| `getPluginReference()` | `PluginReference` | Plugin reference built from `cid` and `plugin` claims |
| `getOutputToken()` | `UnencryptedToken` | Creates an HS512-signed output JWT for backend communication |
| `static getInstance()` | `?InputTokenInterface` | Returns the singleton instance |
| `static setInstance(?InputTokenInterface $token)` | `void` | Sets the singleton instance |

---

### GraphqlInputToken

**Namespace:** `SalesRender\Plugin\Components\Access\Token\GraphqlInputToken`

Implements `InputTokenInterface`. Handles JWT tokens for GraphQL API requests. Uses the singleton pattern -- only one token can be active per request lifecycle.

| Method | Returns | Description |
|---|---|---|
| `__construct(string $token)` | | Parses JWT, verifies via `PublicKey::verify()`, throws `RuntimeException` if an instance already exists |
| `getInputToken()` | `UnencryptedToken` | Returns the parsed input JWT |
| `getPluginReference()` | `PluginReference` | Builds reference from `cid`, `plugin.alias`, `plugin.id` claims |
| `getId()` | `string` | Returns `jti` claim |
| `getCompanyId()` | `string` | Returns `cid` claim |
| `getBackendUri()` | `string` | Returns `iss` claim |
| `getOutputToken()` | `UnencryptedToken` | Creates an HS512-signed JWT containing the input JWT and plugin type, signed with HPT |
| `static getInstance()` | `?InputTokenInterface` | Returns the current singleton instance |
| `static setInstance(?InputTokenInterface $token)` | `void` | Sets or clears the singleton instance |

## Usage Examples

These examples adapt plugin and plugin-core code for `lcobucci/jwt` 5.

### 1. Plugin Registration (from [plugin-core](https://github.com/SalesRender/plugin-core) RegistrationAction)

The SR backend sends a JWT containing the HPT. The plugin parses the token, sets the plugin reference, and stores the Registration model:

```php
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use SalesRender\Plugin\Components\Access\Registration\Registration;
use SalesRender\Plugin\Components\Db\Components\Connector;
use SalesRender\Plugin\Components\Db\Components\PluginReference;

// Parse registration JWT from request body
$parser = new Parser(new JoseEncoder());
$token = $parser->parse($request->getParsedBodyParam('registration'));

// Verify the new token before replacing the stored registration.
$registration = new Registration($token);
$plugin = $token->claims()->get('plugin');
Connector::setReference(new PluginReference(
    $token->claims()->get('cid'),
    $plugin['alias'],
    $plugin['id']
));

if ($old = Registration::find()) {
    $old->delete();
}
$registration->save();
```

### 2. Protected Middleware -- Verifying Incoming Requests (from [plugin-core](https://github.com/SalesRender/plugin-core) ProtectedMiddleware)

Every protected endpoint verifies the incoming JWT via the `X-PLUGIN-TOKEN` header:

```php
use SalesRender\Plugin\Components\Access\Registration\Registration;
use SalesRender\Plugin\Components\Access\Token\GraphqlInputToken;
use SalesRender\Plugin\Components\Db\Components\Connector;
use Slim\Exception\HttpException;

// Extract JWT from header
$jwt = $request->getHeader('X-PLUGIN-TOKEN')[0] ?? '';

if (empty($jwt)) {
    throw new HttpException($request, 'X-PLUGIN-TOKEN not found', 401);
}

try {
    // Parse and verify the JWT (RS512 verification happens inside)
    $token = new GraphqlInputToken($jwt);
    GraphqlInputToken::setInstance($token);
} catch (Exception $exception) {
    throw new HttpException($request, $exception->getMessage(), 403);
}

// Set plugin reference for scoped database queries
Connector::setReference($token->getPluginReference());

// Ensure the plugin has been registered
if (Registration::find() === null) {
    throw new HttpException($request, 'Plugin was not registered', 403);
}
```

### 3. Using Output Token for API Requests (from [plugin-macros-example](https://github.com/SalesRender/plugin-macros-example))

After verification, the output token is used to authenticate requests back to the backend:

```php
use SalesRender\Plugin\Components\Access\Token\GraphqlInputToken;
use SalesRender\Plugin\Components\ApiClient\ApiClient;

$token = GraphqlInputToken::getInstance();
$client = new ApiClient(
    rtrim($token->getBackendUri(), '/') . '/companies/' . $token->getCompanyId() . '/CRM',
    $token->getOutputToken()->toString()
);
```

### 4. Making Special Requests to Backend (from [plugin-core-logistic](https://github.com/SalesRender/plugin-core-logistic) BatchShippingHandler)

The `makeSpecialRequest` method creates an HS512-signed JWT and sends it to the backend:

```php
use SalesRender\Plugin\Components\Access\Registration\Registration;

// Add orders to a shipping batch
Registration::find()->makeSpecialRequest(
    'PATCH',
    $uri,
    [
        'shippingId' => $shippingId,
        'orders' => $orders,
        'lockId' => $this->lockId,
    ],
    60 * 10 // TTL: 10 minutes
);
```

### 5. Creating Special Request Tokens Manually (from [plugin-core-pbx](https://github.com/SalesRender/plugin-core-pbx) CdrSender)

When you need to pass the token string to a deferred request dispatcher rather than sending immediately:

```php
use SalesRender\Plugin\Components\Access\Registration\Registration;
use SalesRender\Plugin\Components\Db\Components\Connector;
use SalesRender\Plugin\Components\SpecialRequestDispatcher\Components\SpecialRequest;
use XAKEPEHOK\Path\Path;

$registration = Registration::find();
$uri = (new Path($registration->getClusterUri()))
    ->down('companies')
    ->down(Connector::getReference()->getCompanyId())
    ->down('CRM/plugin/pbx/cdr');

$ttl = 60 * 60 * 24; // 24 hours
$jwt = $registration->getSpecialRequestToken($this->cdr, $ttl);

// Use the token string in a deferred request
$request = new SpecialRequest(
    'PATCH',
    (string) $uri,
    $jwt->toString(),
    time() + $ttl,
    202
);
```

### 6. Integration Plugin -- Sending GraphQL Mutations (from plugin-integration-taplink)

Using `makeSpecialRequest` to execute GraphQL mutations on the backend:

```php
use SalesRender\Plugin\Components\Access\Registration\Registration;
use SalesRender\Plugin\Components\Db\Components\Connector;

$registration = Registration::find();
$reference = Connector::getReference();

$registration->makeSpecialRequest(
    'POST',
    rtrim($registration->getClusterUri(), '/') . "/companies/{$reference->getCompanyId()}/CRM/plugin/integration",
    [
        'query' => 'mutation ($input: AddOrderInput!) { orderMutation { addOrder(input: $input) { id } } }',
        'variables' => ['input' => $variables],
    ],
    300 // TTL: 5 minutes
);
```

### 7. Verifying Special Requests (from [plugin-core](https://github.com/SalesRender/plugin-core) SpecialRequestAction)

Incoming special requests from the backend are verified using `PublicKey::verify()` directly:

```php
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use SalesRender\Plugin\Components\Access\PublicKey\PublicKey;
use SalesRender\Plugin\Components\Access\Registration\Registration;
use SalesRender\Plugin\Components\Db\Components\Connector;
use SalesRender\Plugin\Components\Db\Components\PluginReference;
use Slim\Exception\HttpException;

$token = (new Parser(new JoseEncoder()))->parse($request->getParsedBodyParam('request'));
PublicKey::verify($token);
$claims = $token->claims()->all();
Connector::setReference(new PluginReference(
    $claims['cid'],
    $claims['plugin']['alias'],
    $claims['plugin']['id']
));

// Verify registration exists
if (Registration::find() === null) {
    throw new HttpException($request, 'Plugin was not registered', 403);
}
```

### 8. Checking Settings Access (from [plugin-core](https://github.com/SalesRender/plugin-core) SettingsAccessMiddleware)

Reading claims from the verified token singleton to check permissions:

```php
use SalesRender\Plugin\Components\Access\Token\GraphqlInputToken;
use Slim\Exception\HttpException;

$isSettingsAllowed = GraphqlInputToken::getInstance()
    ->getInputToken()
    ->claims()->get('settings', false);

if (!$isSettingsAllowed) {
    throw new HttpException($request, 'Access to settings is not allowed', 403);
}
```

### 9. Reading Registration Metadata (from plugin-logistic-sphere)

Accessing the country and currency stored during registration:

```php
use SalesRender\Plugin\Components\Access\Registration\Registration;

$currency = Registration::find()->getCurrency(); // e.g., "USD"
```

### 10. Batch Operations -- Using GraphqlInputToken Singleton (from [plugin-core](https://github.com/SalesRender/plugin-core) BatchPrepareAction)

The token singleton is shared across the request lifecycle:

```php
use SalesRender\Plugin\Components\Access\Token\GraphqlInputToken;
use SalesRender\Plugin\Components\ApiClient\ApiFilterSortPaginate;
use SalesRender\Plugin\Components\Batch\Batch;
use SalesRender\Plugin\Components\Translations\Translator;

$batch = new Batch(
    GraphqlInputToken::getInstance(),
    new ApiFilterSortPaginate($filters, $sort, 100),
    Translator::getLang(),
    $request->getParam('arguments', [])
);
$batch->save();
```

## JWT Claim Structure

### Incoming JWT from Backend (RS512)

| Claim/Header | Description |
|---|---|
| `pkey` (header) | MD5 hash of the public key used for signing |
| `iss` | Issuer -- backend cluster URI (e.g., `https://backend.salesrender.com`) |
| `aud` | Audience -- plugin's own URI (`LV_PLUGIN_SELF_URI`) |
| `cid` | Company ID |
| `plugin` | Object with `alias` and `id` fields |
| `jti` | JWT ID (unique identifier) |
| `HPT` | HandshakePluginToken (only present in registration tokens) |
| `country` | 2-character country code (only in registration tokens) |
| `currency` | 3-character currency code (only in registration tokens) |
| `settings` | Boolean flag indicating whether settings access is allowed (in GraphQL tokens) |

### Outgoing JWT from Plugin (HS512)

#### Output Token (GraphqlInputToken::getOutputToken)

| Claim | Description |
|---|---|
| `jwt` | The original input JWT string |
| `plugin` | Plugin type from `Info::getInstance()->getType()` |

#### Special Request Token (Registration::getSpecialRequestToken)

| Claim | Description |
|---|---|
| `iss` | Plugin's own URI (`LV_PLUGIN_SELF_URI`) |
| `aud` | Backend cluster URI |
| `cid` | Company ID |
| `plugin` | Object with `alias` and `id` |
| `body` | Request payload array |
| `exp` | Expiration time (`time() + $ttl`) |

## See Also

- [salesrender/plugin-component-db](https://github.com/SalesRender/plugin-component-db) -- Database model layer, `Model`, `SinglePluginModelInterface`
- [salesrender/plugin-component-guzzle](https://github.com/SalesRender/plugin-component-guzzle) -- HTTP client used for public key download and special requests
- [salesrender/plugin-component-info](https://github.com/SalesRender/plugin-component-info) -- Plugin info/type metadata
- [salesrender/plugin-core](https://github.com/SalesRender/plugin-core) -- Core plugin framework with `ProtectedMiddleware`, `RegistrationAction`, `SpecialRequestAction`
