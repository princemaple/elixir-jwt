defmodule JWT.Algorithm.HmacTest do
  use ExUnit.Case

  alias JWT.Algorithm.Hmac

  doctest Hmac

  @hs256_key "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9C"
  @hs384_key "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS"
  @hs512_key "ysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hc"

  @signing_input_0 "{\"iss\":\"joe\",\"exp\":1300819380,\"http://example.com/is_root\":true}"
  @signing_input_1 "{\"iss\":\"mike\",\"exp\":1300819380,\"http://example.com/is_root\":false}"

  defp detect_changed_input_or_mac(sha_bits, key) do
    mac_0 = Hmac.sign(sha_bits, key, @signing_input_0)
    assert Hmac.verify?(mac_0, sha_bits, key, @signing_input_0)
    refute Hmac.verify?(mac_0, sha_bits, key, @signing_input_1)

    mac_1 = Hmac.sign(sha_bits, key, @signing_input_1)
    refute Hmac.verify?(mac_1, sha_bits, key, @signing_input_0)
    assert Hmac.verify?(mac_1, sha_bits, key, @signing_input_1)
  end

  test "HS256 sign/3 and verify?/4", do: detect_changed_input_or_mac(:sha256, @hs256_key)

  test "HS384 sign/3 and verify?/4", do: detect_changed_input_or_mac(:sha384, @hs384_key)

  test "HS512 sign/3 and verify?/4", do: detect_changed_input_or_mac(:sha512, @hs512_key)

  test "changed key returns verify?/4 false" do
    sha_bits = :sha256
    key_1 = "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9Z"
    mac = Hmac.sign(sha_bits, @hs256_key, @signing_input_0)
    assert Hmac.verify?(mac, sha_bits, @hs256_key, @signing_input_0)
    refute Hmac.verify?(mac, sha_bits, key_1, @signing_input_0)
  end

  # param validation
  test "sign/3 w unrecognized sha_bits raises" do
    assert_raise FunctionClauseError, fn ->
      Hmac.sign(:sha257, @hs256_key, @signing_input_0)
    end
  end

  test "sign/3 w :sha256 w key length (31) < MAC length (32) raises" do
    assert_raise JWT.SecurityError, fn ->
      Hmac.sign(:sha256, "gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr9", @signing_input_0)
    end
  end

  test "sign/3 w :sha256 w key length == MAC length (32)" do
    mac = Hmac.sign(:sha256, @hs256_key, @signing_input_0)
    assert byte_size(mac) == 32
  end

  test "verify?/4 never accepts a MAC made with another key" do
    right_key = String.duplicate("right-key-", 8)
    wrong_key = String.duplicate("wrong-key-", 8)

    for sha_bits <- [:sha256, :sha384, :sha512], i <- 1..3_000 do
      mac = Hmac.sign(sha_bits, wrong_key, "input-#{i}")
      refute Hmac.verify?(mac, sha_bits, right_key, "input-#{i}")
    end
  end

  test "verify?/4 rejects a MAC with any single bit changed" do
    key = String.duplicate("right-key-", 8)
    mac = Hmac.sign(:sha256, key, "input")
    assert Hmac.verify?(mac, :sha256, key, "input")

    for bit <- 0..(bit_size(mac) - 1) do
      forged = :crypto.exor(mac, <<Integer.pow(2, bit)::256>>)
      refute Hmac.verify?(forged, :sha256, key, "input")
    end
  end

  test "verify?/4 rejects a MAC of another size" do
    mac = Hmac.sign(:sha256, @hs256_key, "input")

    for other <- ["", binary_part(mac, 0, 31), mac <> <<0>>] do
      refute Hmac.verify?(other, :sha256, @hs256_key, "input")
    end
  end
end
