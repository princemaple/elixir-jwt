defmodule JWT.Algorithm.Ecdsa do
  @moduledoc """
  Sign or verify a JSON Web Signature (JWS) structure using EDCSA

  see http://tools.ietf.org/html/rfc7518#section-3.4
  """

  require JWT.Algorithm.SHA, as: SHA

  # RFC 7518 fixes the size of R and S for each curve; the signature is both, joined
  @sha_bits_to_attr %{
    sha256: {:secp256r1, 32},
    sha384: {:secp384r1, 48},
    sha512: {:secp521r1, 66}
  }

  @doc """
  Return a digital signature, or Message Authentication Code (MAC), in the `R || S` format
  that RFC 7518 requires

  ## Example
      iex> {_, private_key} = EcdsaUtil.key_pair
      ...> mac = JWT.Algorithm.Ecdsa.sign(:sha256, private_key, "signing_input")
      ...> byte_size(mac)
      64
  """
  def sign(sha_bits, private_key, signing_input) when SHA.valid?(sha_bits) do
    der = :crypto.sign(:ecdsa, sha_bits, signing_input, [private_key, curve(sha_bits)])
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)

    bits = integer_size(sha_bits) * 8
    <<r::size(bits), s::size(bits)>>
  end

  @doc "Named curve corresponding to sha_bits"
  def curve(sha_bits) do
    {curve, _} = @sha_bits_to_attr[sha_bits]
    curve
  end

  @doc """
  Predicate to verify a digital signature, or Message Authentication Code (MAC)

  Der-encoded signatures are accepted too, as versions up to 1.4 created those.

  ## Example
      iex> {public_key, private_key} = JWT.Algorithm.EcdsaUtil.key_pair
      ...> mac = JWT.Algorithm.Ecdsa.sign(:sha256, private_key, "signing_input")
      ...> JWT.Algorithm.Ecdsa.verify?(mac, :sha256, public_key, "signing_input")
      true
  """
  def verify?(mac, sha_bits, public_key, signing_input) when SHA.valid?(sha_bits) do
    der = to_der(mac, integer_size(sha_bits))
    :crypto.verify(:ecdsa, sha_bits, signing_input, der, [public_key, curve(sha_bits)])
  end

  defp to_der(mac, size) when byte_size(mac) == 2 * size do
    r = mac |> binary_part(0, size) |> :binary.decode_unsigned()
    s = mac |> binary_part(size, size) |> :binary.decode_unsigned()
    :public_key.der_encode(:"ECDSA-Sig-Value", {:"ECDSA-Sig-Value", r, s})
  end

  defp to_der(der, _size), do: der

  defp integer_size(sha_bits) do
    {_, integer_size} = @sha_bits_to_attr[sha_bits]
    integer_size
  end
end
