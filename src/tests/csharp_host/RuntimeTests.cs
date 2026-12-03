// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

using Hyperlight.Component;

static class RuntimeTests
{
    public static void Run()
    {
        Check.Throws<ArgumentOutOfRangeException>(() => new UnicodeScalar(-1), "negative Unicode scalar");
        foreach (var scalar in new[] { 0, 0xd7ff, 0xe000, 0x1f388, 0x10ffff })
        {
            var writer = new WireWriter();
            writer.Char(new UnicodeScalar(scalar));
            var reader = new WireReader(writer.ToArray());
            Check.True(reader.Char().Value == scalar, "Unicode scalar round trip");
        }
        foreach (var scalar in new uint[] { 0xd800, 0xdfff, 0x110000 })
        {
            var writer = new WireWriter();
            writer.U32(scalar);
            Check.Throws<WireFormatException>(() => ReadChar(writer.ToArray()), "invalid Unicode scalar");
        }
        var floats = new WireWriter();
        floats.F32(-0.0f);
        floats.F64(double.NegativeInfinity);
        var floatReader = new WireReader(floats.ToArray());
        Check.True(1.0f / floatReader.F32() == float.NegativeInfinity, "negative zero");
        Check.True(floatReader.F64() == double.NegativeInfinity, "float infinity");
        var text = new WireWriter();
        text.String("");
        text.String("h\u00e9llo \ud83c\udf88");
        var textReader = new WireReader(text.ToArray());
        Check.True(textReader.String() == "", "empty UTF-8 string");
        Check.True(textReader.String() == "h\u00e9llo \ud83c\udf88", "UTF-8 round trip");
        var invalidText = new WireWriter();
        invalidText.Bytes([0xc3, 0x28]);
        Check.Throws<WireFormatException>(() => ReadString(invalidText.ToArray()), "invalid UTF-8");
        Check.Throws<ArgumentException>(() => new WireWriter().String("\ud800"), "lone surrogate");
        Check.True(Option<string?>.Some("a") == Option<string?>.Some("a"), "options equal");
        Check.True(Option<string?>.Some(null) != Option<string?>.None, "some null differs from none");
        Check.True(Result<string, string>.FromOk("x") != Result<string, string>.FromErr("x"), "ok differs from err");

        var table = new ResourceTable<string>();
        var aborted = new CallScope();
        var undone = table.Give("aborted", aborted);
        aborted.End();
        Check.Throws<WireFormatException>(() => table.Borrow(undone), "gift undone before the call");
        var started = new CallScope();
        var kept = table.Give("kept", started);
        started.Commit();
        started.End();
        Check.True(table.Take(kept) == "kept", "gift kept after the call starts");
        Check.True(table.Count == 0, "taken and undone entries are removed");

        var loan = new CallScope();
        var lent = table.Lend("lent", loan);
        Check.Throws<WireFormatException>(() => table.Take(lent), "lent value cannot be taken");
        loan.End();
        Check.True(table.Count == 0, "ended loans are removed");
        Check.Throws<WireFormatException>(() => table.Borrow(lent), "ended loan is invalid");
        Check.True(table.Give("next") > lent, "handles are not reused");
    }

    private static void ReadChar(byte[] bytes)
    {
        var reader = new WireReader(bytes);
        reader.Char();
    }

    private static void ReadString(byte[] bytes)
    {
        var reader = new WireReader(bytes);
        reader.String();
    }
}
