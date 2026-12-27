defmodule JWT.Coding do
  @moduledoc "Encode and decode the JSON objects that a token consists of"

  if not Code.ensure_loaded?(:json), do: raise("yajwt needs Erlang/OTP 27 or later")

  @doc """
  Encode a map

  Dates and times are encoded in the ISO 8601 format; other structs are not supported.

  ## Example
      iex> JWT.Coding.to_json(%{at: ~D[2026-01-02]})
      ~s({"at":"2026-01-02"})
  """
  def to_json(map), do: map |> :json.encode(&encode_value/2) |> IO.iodata_to_binary()

  def encode!(map), do: map |> to_json() |> Base.url_encode64(padding: false)

  defp encode_value(nil, _encoder), do: "null"

  defp encode_value(%module{} = value, encoder)
       when module in [Date, DateTime, NaiveDateTime, Time],
       do: encoder.(module.to_iso8601(value), encoder)

  defp encode_value(%module{}, _encoder) do
    raise ArgumentError, "cannot encode #{inspect(module)} as JSON, convert it to a map first"
  end

  defp encode_value(value, encoder), do: :json.encode_value(value, encoder)

  @doc "Decode a JSON object; anything else is an error"
  @spec decode(binary) :: {:ok, map} | {:error, JWT.DecodeError}
  def decode(binary) do
    with {:ok, json} <- decode64(binary),
         {:ok, object} when is_map(object) <- from_json(json) do
      {:ok, object}
    else
      _ -> {:error, JWT.DecodeError}
    end
  end

  @doc """
  Decode base64url, accepting only the one encoding that RFC 7515 allows for a value

  `Base` also accepts padding and unused bits that are set, so a token could be rewritten into
  others that verify as well.

  ## Example
      iex> JWT.Coding.decode64("Zg")
      {:ok, "f"}
      iex> JWT.Coding.decode64("Zg==")
      :error
      iex> JWT.Coding.decode64("Zh")
      :error
  """
  @spec decode64(binary) :: {:ok, binary} | :error
  def decode64(binary) do
    with {:ok, decoded} <- Base.url_decode64(binary, padding: false),
         ^binary <- Base.url_encode64(decoded, padding: false) do
      {:ok, decoded}
    else
      _ -> :error
    end
  end

  defp from_json(json) do
    {value, :ok, rest} = :json.decode(json, :ok, %{null: nil})
    if rest =~ ~r/\A[ \t\r\n]*\z/, do: {:ok, value}, else: :error
  rescue
    _ in [ArgumentError, ErlangError] -> :error
  end

  @doc """
  Convert the keys of decoded JSON, at every level

  * `:strings` leaves them as they are
  * `:atoms` creates atoms, which are never garbage collected
  * `:atoms!` uses existing atoms, and raises when there is none

  ## Example
      iex> JWT.Coding.convert_keys(%{"a" => [%{"b" => 1}]}, :atoms)
      %{a: [%{b: 1}]}
  """
  def convert_keys(value, :strings), do: value
  def convert_keys(value, :atoms), do: map_keys(value, &String.to_atom/1)
  def convert_keys(value, :atoms!), do: map_keys(value, &String.to_existing_atom/1)

  defp map_keys(%{} = map, fun),
    do: Map.new(map, fn {key, value} -> {fun.(key), map_keys(value, fun)} end)

  defp map_keys(list, fun) when is_list(list), do: Enum.map(list, &map_keys(&1, fun))
  defp map_keys(value, _fun), do: value
end
