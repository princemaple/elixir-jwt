defmodule JWT.WycheproofTest do
  use ExUnit.Case, async: true

  alias JWT.Algorithm.{Ecdsa, Hmac, Rsa}

  @fixtures "test/fixtures/wycheproof"
  @supported ~w(HS256 HS384 HS512 RS256 RS384 RS512 ES256 ES384 ES512)

  # These vectors are mislabeled: the first two are well-formed tokens with the right MAC, and the
  # others have a "?", while RFC 7515 requires rejecting characters outside of the alphabet
  @mislabeled %{367 => "valid", 370 => "valid", 372 => "invalid", 373 => "invalid"}

  test "JSON Web Signatures" do
    results =
      for group <- groups("json_web_signature"),
          jwk = group["public"] || group["private"],
          alg = algorithm(jwk),
          alg in @supported,
          test <- group["tests"] do
        test = %{test | "result" => Map.get(@mislabeled, test["tcId"], test["result"])}
        {test, match?({:ok, _}, JWT.Jws.verify(test["jws"], alg, key(jwk)))}
      end

    assert_results(results, 322)
  end

  for {bits, count} <- [{256, 84}, {384, 84}, {512, 84}] do
    test "HMAC w SHA-#{bits}" do
      results =
        for group <- groups("hmac_sha#{unquote(bits)}"),
            # Others have a truncated tag, or a key shorter than RFC 7518 allows
            group["tagSize"] == unquote(bits) and group["keySize"] >= unquote(bits),
            test <- group["tests"] do
          [tag, key, msg] = Enum.map(["tag", "key", "msg"], &hex(test[&1]))
          {test, Hmac.verify?(tag, unquote(:"sha#{bits}"), key, msg)}
        end

      assert_results(results, unquote(count))
    end
  end

  for {bits, curve, count} <- [{256, "256r1", 262}, {384, "384r1", 280}, {512, "521r1", 318}] do
    test "ECDSA w SHA-#{bits}" do
      results =
        for group <- groups("ecdsa_secp#{unquote(curve)}_sha#{unquote(bits)}_p1363"),
            key = hex(group["publicKey"]["uncompressed"]),
            test <- group["tests"] do
          {test, Ecdsa.verify?(hex(test["sig"]), unquote(:"sha#{bits}"), key, hex(test["msg"]))}
        end

      assert_results(results, unquote(count))
    end
  end

  for {bits, count} <- [{256, 258}, {384, 257}, {512, 258}] do
    test "RSA w SHA-#{bits}" do
      results =
        for group <- groups("rsa_signature_2048_sha#{unquote(bits)}"),
            %{"publicExponent" => e, "modulus" => n} = group["publicKey"],
            key = Enum.map([e, n], &:binary.decode_unsigned(hex(&1))),
            test <- group["tests"],
            test["result"] != "acceptable" do
          {test, Rsa.verify?(hex(test["sig"]), unquote(:"sha#{bits}"), key, hex(test["msg"]))}
        end

      assert_results(results, unquote(count))
    end
  end

  # The count makes sure that a changed file format doesn't skip vectors silently
  defp assert_results(results, count) do
    wrong =
      for {test, verified?} <- results, verified? != (test["result"] == "valid") do
        {test["tcId"], test["comment"], test["result"]}
      end

    assert wrong == []
    assert length(results) == count
    assert Enum.any?(results, fn {_, verified?} -> verified? end)
  end

  defp groups(name) do
    json = File.read!(Path.join(@fixtures, "#{name}_test.json"))
    :json.decode(json, :ok, %{null: nil}) |> elem(0) |> Map.fetch!("testGroups")
  end

  # The vectors of RFC 7520 name the algorithm after the curve, P-521
  defp algorithm(%{"alg" => "ES521"}), do: "ES512"
  defp algorithm(jwk), do: jwk["alg"] || "none given"

  defp key(%{"kty" => "oct", "k" => k}), do: base64(k)
  defp key(%{"kty" => "EC", "x" => x, "y" => y}), do: <<4, base64(x)::binary, base64(y)::binary>>

  defp key(%{"kty" => "RSA", "e" => e, "n" => n}),
    do: Enum.map([e, n], &:binary.decode_unsigned(base64(&1)))

  defp base64(value), do: Base.url_decode64!(value, padding: false)
  defp hex(value), do: Base.decode16!(value, case: :mixed)
end
