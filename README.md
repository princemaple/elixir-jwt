# Yet another JWT lib for Elixir

This is a rewrite of [json_web_token_ex](https://github.com/garyf/json_web_token_ex)
with [jwt_claims_ex](https://github.com/garyf/jwt_claims_ex) merged in,
both created by [@garyf](https://github.com/garyf).

Many things were simplified during the rewrite, code was cleaned up as well.

## Installation

The package can be installed by adding `yajwt` to your list of dependencies in `mix.exs`:

```elixir
def deps do
  [{:yajwt, "~> 2.1"}]
end
```

It needs Elixir 1.17 or later, and Erlang/OTP 27 or later.

### Upgrading from 1.x

* JSON is handled by Erlang's `:json` instead of Jason. Convert structs in claims to maps, apart
  from dates and times.
* `decode: [keys: :atoms]` is now `keys: :atoms`. In 1.x that option also turned off the
  validation of claims.
* When **aud**, **iss** or **jti** is given to `JWT.verify/2`, tokens without that claim are rejected.
* ES256, ES384 and ES512 signatures have the format that RFC 7518 requires, so other libraries
  accept them. Versions 1.x can't verify these, but 2.x still verifies those of 1.x: upgrade
  the verifying side first.
* Malformed tokens return an error instead of raising, and any that can't be decoded return
  `JWT.DecodeError`.
* Tokens with a `crit` header, and tokens for alg `"none"` that have a signature, are rejected.

## Usage

### JWT.sign(claims, options)

Returns a JSON Web Token string

`claims` (required) map

`options` (required) map

* **alg** (optional, default: `"HS256"`)
* **key** (required unless alg is "none")

Include any JWS JOSE header parameters ([RFC 7515][rfc7515]) in the options map

Example

```elixir

# sign with default algorithm, HMAC SHA256
jwt = JWT.sign(%{foo: "bar"}, %{key: "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9C"})

# sign with RSA SHA256 algorithm
private_key = JWT.Algorithm.RsaUtil.private_key("path/to/", "key.pem")
opts = %{
  alg: "RS256",
  key: private_key
}

jwt = JWT.sign(%{foo: "bar"}, opts)

# unsecured token (algorithm is "none")
jwt = JWT.sign(%{foo: "bar"}, %{alg: "none"})

```

### JWT.verify(jwt, options)

Returns a tuple, either:
* \{:ok, claims\}, a JWT claims set map, if the Message Authentication Code (MAC), or signature, is verified
* \{:error, exception}, if the token is malformed or its signature is wrong
* \{:error, rejected_claims\}, a keyword list, if registered claims are rejected

`"jwt"` (required) is a JSON web token string

`options` (required) map

* **alg** (optional, default: `"HS256"`)
* **key** (required unless alg is "none")
* **aud**, **iss**, **jti** (optional) the expected value of the claim; tokens with another value,
  or without the claim, are rejected
* **require** (optional) a list of claims that must be present, such as `[:exp]`. Without it, a token
  that has no **exp** never expires
* **leeway** (optional, default: `0`) seconds that clocks may differ when **exp**, **nbf** and **iat**
  are checked
* **keys** (optional, default: `:strings`) `:atoms` or `:atoms!` (existing atoms only) to get atom keys

Example

```elixir

key = "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9C"
secure_jwt_example = JWT.sign(%{foo: "bar"}, %{key: key})

# verify with default algorithm, HMAC SHA256
{:ok, claims} = JWT.verify(secure_jwt_example, %{key: key})

# Or with the bang version
claims = JWT.verify!(secure_jwt_example, %{key: key})

# verify with RSA SHA256 algorithm
opts = %{
  alg: "RS256",
  key: < RSA public key >
}

{:ok, claims} = JWT.verify(jwt, opts)

# unsecured token (algorithm is "none")
unsecured_jwt_example = JWT.sign(%{foo: "bar"}, %{alg: "none"})

{:ok, claims} = JWT.verify(unsecured_jwt_example, %{alg: "none"})

```

### Supported encryption algorithms

alg Param Value | Digital Signature or MAC Algorithm
------|------
HS256 | HMAC using SHA-256 per [RFC 2104][rfc2104]
HS384 | HMAC using SHA-384
HS512 | HMAC using SHA-512
RS256 | RSASSA-PKCS-v1_5 using SHA-256 per [RFC3447][rfc3447]
RS384 | RSASSA-PKCS-v1_5 using SHA-384
RS512 | RSASSA-PKCS-v1_5 using SHA-512
ES256 | ECDSA using P-256 and SHA-256 per [DSS][dss]
ES384 | ECDSA using P-384 and SHA-384
ES512 | ECDSA using P-521 and SHA-512
none | No digital signature or MAC performed (unsecured)

### Registered claim names

The following claims are supported. All but **sub** are validated when the JWT is verified.
* **iss** (Issuer)
* **sub** (Subject)
* **aud** (Audience)
* **exp** (Expiration Time)
* **nbf** (Not Before)
* **iat** (Issued At)
* **jti** (JWT ID)

[rfc2104]: http://tools.ietf.org/html/rfc2104
[rfc3447]: http://tools.ietf.org/html/rfc3447
[rfc7515]: http://tools.ietf.org/html/rfc7515
[rfc7516]: http://tools.ietf.org/html/rfc7516
[rfc7518]: http://tools.ietf.org/html/rfc7518
[rfc7519]: http://tools.ietf.org/html/rfc7519
[dss]: http://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf

[thomson-postel]: https://tools.ietf.org/html/draft-thomson-postel-was-wrong-00

[travis]: https://travis-ci.org/garyf/json_web_token_ex
[ci_img]: https://travis-ci.org/garyf/json_web_token_ex.svg?branch=master
[hex_docs]: http://hexdocs.pm/json_web_token
[hd_img]: http://img.shields.io/badge/docs-hexpm-blue.svg

[jwt_claims]: https://github.com/garyf/jwt_claims_ex
