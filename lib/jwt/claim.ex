defmodule JWT.Claim do
  @moduledoc """
  Verify JSON Web Token (JWT) claims

  see http://tools.ietf.org/html/rfc7519#section-4.1
  """

  @registered_claims [:aud, :exp, :iat, :iss, :jti, :nbf]

  # Claims compared with an option, so a token without them is rejected when it is given
  @expected_claims [:aud, :iss, :jti]

  @doc """
  Collect JWT claims that fail validation

  ## Example
      iex> seconds = DateTime.to_unix(DateTime.utc_now) + 1
      ...> claims = %{"exp" => seconds}
      ...> JWT.Claim.verify(claims, %{})
      :ok

      iex> claims = %{"aud" => "Someone else"}
      ...> JWT.Claim.verify(claims, %{aud: "You"})
      {:error, [aud: "Someone else"]}

      iex> JWT.Claim.verify(%{}, %{aud: "You"})
      {:error, [aud: nil]}

      iex> JWT.Claim.verify(%{}, %{require: [:exp]})
      {:error, [exp: nil]}

  Returns `:ok`, or an error with any registered claims that fail validation. An `aud`, `iss`
  or `jti` that is expected in the options but missing from the claims fails as `nil`, and so
  does any claim listed in the `:require` option.
  """
  @spec verify(map, map) :: :ok | {:error, Keyword.t()}
  def verify(claims, options) do
    @registered_claims
    |> Enum.reduce([], fn claim, rejected ->
      if reject?(claim, Map.fetch(claims, to_string(claim)), options) do
        [{claim, claims[to_string(claim)]} | rejected]
      else
        rejected
      end
    end)
    |> reject_missing(claims, options)
    |> format_result
  end

  @doc "Seconds that clocks may differ, from the `:leeway` option"
  @spec leeway(map) :: non_neg_integer
  def leeway(options) do
    case Map.get(options, :leeway, 0) do
      seconds when is_integer(seconds) and seconds >= 0 -> seconds
      other -> raise ArgumentError, ":leeway must be a number of seconds, got: #{inspect(other)}"
    end
  end

  defp reject_missing(rejected, claims, options) do
    missing =
      for claim <- required(options),
          claims[to_string(claim)] == nil,
          not Keyword.has_key?(rejected, claim),
          do: {claim, nil}

    rejected ++ missing
  end

  defp required(options) do
    required = Map.get(options, :require, [])

    if is_list(required) and Enum.all?(required, &is_atom/1) do
      required
    else
      raise ArgumentError, ":require must be a list of atoms, got: #{inspect(required)}"
    end
  end

  defp reject?(claim, {:ok, value}, options),
    do: apply(claim_module(claim), :reject?, [value, options])

  defp reject?(claim, :error, options),
    do: claim in @expected_claims and Map.get(options, claim) != nil

  defp format_result([]), do: :ok
  defp format_result(rejected_claims), do: {:error, rejected_claims}

  for claim <- @registered_claims do
    base_name = claim |> Atom.to_string() |> Macro.camelize()
    full_name = Module.concat(JWT.Claim, base_name)
    defp claim_module(unquote(claim)), do: unquote(full_name)
  end
end
