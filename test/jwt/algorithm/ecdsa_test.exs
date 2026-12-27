defmodule JWT.Algorithm.EcdsaTest do
  use ExUnit.Case

  alias JWT.Algorithm.Ecdsa
  alias JWT.Algorithm.EcdsaUtil

  doctest Ecdsa

  @key_pair_256k1 EcdsaUtil.key_pair()

  @signing_input_0 "{\"iss\":\"joe\",\"exp\":1300819380,\"http://example.com/is_root\":true}"
  @signing_input_1 "{\"iss\":\"mike\",\"exp\":1300819380,\"http://example.com/is_root\":false}"

  # R and S vary in size, so a missing padding shows up in some signatures only
  for {sha_bits, size, count} <- [{:sha256, 64, 600}, {:sha384, 96, 50}, {:sha512, 132, 50}] do
    test "sign/3 w #{sha_bits} returns a mac that is always #{size} bytes" do
      {public_key, private_key} = EcdsaUtil.key_pair(unquote(sha_bits))

      for i <- 1..unquote(count) do
        mac = Ecdsa.sign(unquote(sha_bits), private_key, "input-#{i}")
        assert byte_size(mac) == unquote(size)
        assert Ecdsa.verify?(mac, unquote(sha_bits), public_key, "input-#{i}")
      end
    end

    test "verify?/4 w #{sha_bits} accepts a der encoded mac from older versions" do
      sha_bits = unquote(sha_bits)
      {public_key, private_key} = EcdsaUtil.key_pair(sha_bits)
      key = [private_key, Ecdsa.curve(sha_bits)]
      mac = :crypto.sign(:ecdsa, sha_bits, @signing_input_0, key)

      assert Ecdsa.verify?(mac, sha_bits, public_key, @signing_input_0)
      refute Ecdsa.verify?(mac, sha_bits, public_key, @signing_input_1)
    end

    test "verify?/4 w #{sha_bits} rejects malformed macs" do
      {public_key, _} = EcdsaUtil.key_pair(unquote(sha_bits))
      zeros = :binary.copy(<<0>>, unquote(size))

      for mac <- ["", "short", zeros, :binary.copy(<<255>>, unquote(size)), zeros <> "x"] do
        refute Ecdsa.verify?(mac, unquote(sha_bits), public_key, @signing_input_0)
      end
    end
  end

  defp detect_changed_input_or_mac(sha_bits) do
    {public_key, private_key} = EcdsaUtil.key_pair(sha_bits)

    mac_0 = Ecdsa.sign(sha_bits, private_key, @signing_input_0)
    assert Ecdsa.verify?(mac_0, sha_bits, public_key, @signing_input_0)
    refute Ecdsa.verify?(mac_0, sha_bits, public_key, @signing_input_1)

    mac_1 = Ecdsa.sign(sha_bits, private_key, @signing_input_1)
    refute Ecdsa.verify?(mac_1, sha_bits, public_key, @signing_input_0)
    assert Ecdsa.verify?(mac_1, sha_bits, public_key, @signing_input_1)
  end

  test "ES256 sign/3 and verify?/4", do: detect_changed_input_or_mac(:sha256)

  test "ES384 sign/3 and verify?/4", do: detect_changed_input_or_mac(:sha384)

  test "ES512 sign/3 and verify?/4", do: detect_changed_input_or_mac(:sha512)

  test "changed key returns verify?/4 false" do
    {_, private_key} = @key_pair_256k1
    {other_public_key, _} = EcdsaUtil.key_pair()

    sha_bits = :sha256
    mac = Ecdsa.sign(sha_bits, private_key, @signing_input_0)
    refute Ecdsa.verify?(mac, sha_bits, other_public_key, @signing_input_0)
  end

  test "sign/3 w unrecognized sha_bits raises" do
    {_, private_key} = @key_pair_256k1

    assert_raise FunctionClauseError, fn ->
      Ecdsa.sign(:sha257, private_key, @signing_input_0)
    end
  end
end
