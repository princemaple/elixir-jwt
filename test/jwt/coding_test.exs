defmodule JWT.CodingTest do
  use ExUnit.Case

  alias JWT.Coding

  doctest Coding

  defp decode_json(json), do: json |> Base.url_encode64(padding: false) |> Coding.decode()

  test "encode!/1 does decode/1" do
    map = %{"a" => nil, "b" => [true, false, 1, -1.5, nil], "c" => %{"d" => "é\"\\\n"}, "e" => []}
    assert {:ok, map} == map |> Coding.encode!() |> Coding.decode()
  end

  test "to_json/1 encodes dates and times" do
    assert Coding.to_json(%{at: ~U[2026-01-02 03:04:05Z]}) == ~s({"at":"2026-01-02T03:04:05Z"})
  end

  test "to_json/1 w another struct raises" do
    assert_raise ArgumentError, ~r/URI/, fn -> Coding.to_json(%{uri: URI.parse("a")}) end
  end

  test "decode/1 accepts whitespace around the object" do
    assert {:ok, %{"a" => nil}} == decode_json(" {\"a\": null}\r\n\t ")
  end

  test "decode/1 rejects anything but one JSON object" do
    for json <- ["", " ", "{", "{} {}", "{}x", "{}\0", "[]", "1", "null", "nil", "{\"a\":1e999}"] do
      assert {:error, JWT.DecodeError} == decode_json(json)
    end
  end
end
