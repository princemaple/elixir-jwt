defmodule JWTTest do
  use ExUnit.Case

  doctest JWT

  @hs256_key "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9C"
  @key_id "test-key"
  @claims %{"abc" => "def", "num" => 1_300_819_380, "http://example.com/is_root" => true}

  defp sign_does_verify(options, claims \\ @claims) do
    jwt = JWT.sign(claims, options)
    {:ok, verified_claims} = JWT.verify(jwt, options)
    assert verified_claims === claims
  end

  test "sign/2 w 'none' alg (and no key) does verify/2" do
    sign_does_verify(%{alg: "none"})
  end

  test "sign/2 w default alg (HS256) does verify/2" do
    sign_does_verify(%{key: @hs256_key})
  end

  test "sign/2 w explicit alg does verify/2" do
    sign_does_verify(%{alg: "HS256", key: @hs256_key})
  end

  test "sign/2 w explicit alg and wrong key returns error" do
    wrong_key = "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9Z"
    options = %{alg: "HS256", key: @hs256_key}
    jwt = JWT.sign(@claims, options)
    assert {:error, JWT.InvalidSignatureError} == JWT.verify(jwt, %{alg: "HS256", key: wrong_key})
  end

  test "unify_header/1 w key, w/o alg returns default alg and filters key" do
    assert JWT.unify_header(key: @hs256_key) == %{typ: "JWT", alg: "HS256"}
  end

  test "unify_header/1 w key, w alg returns alg and filters key" do
    assert JWT.unify_header(alg: "RS256", key: "rs_256_key") == %{typ: "JWT", alg: "RS256"}
  end

  test "unify_header/1 w/o key, w alg 'none'" do
    assert JWT.unify_header(alg: "none") == %{typ: "JWT", alg: "none"}
  end

  test "unify_header/1 with key and key id includes the key id" do
    assert JWT.unify_header(key: @hs256_key, kid: @key_id) == %{
             typ: "JWT",
             alg: "HS256",
             kid: "test-key"
           }
  end

  test "unify_header/1 excludes header that is not registered" do
    assert JWT.unify_header(key: @hs256_key, notstandard: "value") == %{typ: "JWT", alg: "HS256"}
  end

  describe "claims decoded with atom keys" do
    @options %{key: @hs256_key, keys: :atoms}

    test "are returned by verify/2 when valid" do
      exp = DateTime.to_unix(DateTime.utc_now()) + 60
      jwt = JWT.sign(%{exp: exp, name: "joe"}, @options)

      assert {:ok, %{exp: exp, name: "joe"}} == JWT.verify(jwt, @options)
      assert %{exp: exp, name: "joe"} == JWT.verify!(jwt, @options)
    end

    test "are converted at every level, or only to existing atoms" do
      jwt = JWT.sign(%{user: %{roles: [%{name: "admin"}]}}, @options)
      claims = %{user: %{roles: [%{name: "admin"}]}}

      assert {:ok, claims} == JWT.verify(jwt, @options)
      assert {:ok, claims} == JWT.verify(jwt, %{@options | keys: :atoms!})

      unknown = JWT.sign(%{"no_such_atom_#{System.unique_integer()}" => 1}, @options)
      assert_raise ArgumentError, fn -> JWT.verify(unknown, %{@options | keys: :atoms!}) end
    end

    test "are still validated" do
      expired = JWT.sign(%{exp: 1}, @options)
      assert {:error, [exp: 1]} == JWT.verify(expired, @options)
      assert_raise JWT.ClaimValidationError, fn -> JWT.verify!(expired, @options) end

      other = JWT.sign(%{aud: "other"}, @options)
      assert {:error, [aud: "other"]} == JWT.verify(other, Map.put(@options, :aud, "me"))
    end
  end

  test "verify!/2 raises the error that verify/2 returns" do
    jwt = JWT.sign(@claims, %{key: @hs256_key})

    assert_raise JWT.InvalidSignatureError, fn ->
      JWT.verify!(jwt <> "AAAA", %{key: @hs256_key})
    end

    assert_raise JWT.DecodeError, fn -> JWT.verify!("%.e30.e30", %{key: @hs256_key}) end
  end

  describe "malformed tokens" do
    alias JWT.Algorithm.EcdsaUtil
    alias JWT.Algorithm.RsaUtil

    # Anything a client can send, so verify/2 must return an error and not raise
    test "return an error" do
      {ec_key, _} = EcdsaUtil.key_pair()
      rsa_key = RsaUtil.public_key("test/fixtures/rsa", "public_key.pem")

      values =
        ["", "%", "e30", "AAAA", encode("1"), encode("[]"), encode(~s("x")), encode("null")] ++
          [encode("{"), encode(<<255>>), encode(~s({"exp":1e999})), String.duplicate("A", 500)]

      for {alg, key} <- [{"HS256", @hs256_key}, {"ES256", ec_key}, {"RS256", rsa_key}],
          header <- [encode(~s({"alg":"#{alg}"})) | values],
          payload <- values,
          signature <- values,
          jwt <- [Enum.join([header, payload, signature], "."), header, header <> "." <> payload] do
        assert {:error, _} = JWT.verify(jwt, %{alg: alg, key: key})
      end
    end

    test "return an error when a signed payload is not an object" do
      for payload <- ["[]", "1", ~s("x"), "null"] do
        jwt = JWT.Jws.sign(%{alg: "HS256"}, payload, @hs256_key)
        assert {:error, JWT.DecodeError} == JWT.verify(jwt, %{key: @hs256_key})
      end
    end

    defp encode(value), do: Base.url_encode64(value, padding: false)
  end

  test "verify/2 takes require and leeway" do
    options = %{key: @hs256_key, require: [:exp], leeway: 30}

    assert {:error, [exp: nil]} == JWT.verify(JWT.sign(%{}, options), options)

    claims = %{"exp" => DateTime.to_unix(DateTime.utc_now()) - 10}
    assert {:ok, claims} == JWT.verify(JWT.sign(claims, options), options)
  end

  test "verify/2 rejects other encodings of a valid token" do
    options = %{key: @hs256_key}
    jwt = JWT.sign(@claims, options)
    assert {:ok, _} = JWT.verify(jwt, options)

    # 32 bytes leave the last 2 bits of the signature unused
    <<rest::binary-size(byte_size(jwt) - 1), last>> = jwt
    alphabet = Enum.concat([?A..?Z, ?a..?z, ?0..?9, ~c"-_"])
    same_bytes = Enum.at(alphabet, Enum.find_index(alphabet, &(&1 == last)) + 1)

    for other <- [jwt <> "=", <<rest::binary, same_bytes>>] do
      assert {:error, JWT.InvalidSignatureError} == JWT.verify(other, options)
    end
  end
end
