using System.Diagnostics;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Xunit;

namespace Sequrus.Tests;

// Runs the real sequrus tool (Sequrus.Cli.dll, copied next to the tests) with redirected stdin.
public sealed class CliTests
{
    private readonly string _key = SequrusKey.Generate();

    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    public async Task EncryptThenDecrypt_ViaStdin_DropsOnlyOneTrailingLineBreak()
    {
        var encrypted = await Run("line1\nline2\n\n", "encrypt");
        encrypted.ExitCode.Should().Be(0, encrypted.Error);

        var decrypted = await Run(encrypted.Output, "decrypt");

        decrypted.ExitCode.Should().Be(0, decrypted.Error);
        // The secret keeps its own line break; WriteLine adds one more.
        decrypted.Output.Should().Be("line1\nline2\n" + Environment.NewLine);
    }

    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    public async Task Decrypt_UndecryptableValue_ExitsWithOne()
    {
        var result = await Run("sq1:AAAA", "decrypt");

        result.ExitCode.Should().Be(1);
        result.Output.Should().BeEmpty();
        result.Error.Should().StartWith("error:");
    }

    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    public async Task Encrypt_SecretAsArgument_ExitsWithTwoWithoutEchoingIt()
    {
        var result = await Run("", "encrypt", "hunter2");

        result.ExitCode.Should().Be(2);
        result.Output.Should().BeEmpty();
        result.Error.Should().NotContain("hunter2");
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Reencrypt_RewritesTokensWithFirstKeyAndKeepsText()
    {
        var oldKey = SequrusKey.Generate();
        var token = new SequrusCipher(oldKey).Encrypt("secret");

        var result = await Run($"{{\"Db\": \"Password={token}\"}}", "reencrypt", keyList: $"{_key},{oldKey}");

        result.ExitCode.Should().Be(0, result.Error);
        result.Output.Should().NotContain(token);
        new SequrusCipher(_key).DecryptConnectionString(result.Output).Should().Be("{\"Db\": \"Password=secret\"}");
    }

    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    public async Task EncryptThenDecrypt_NonAsciiViaStdin_UsesUtf8()
    {
        // On Windows the console encodings are an OEM code page; the piped bytes must still be read as UTF-8.
        const string SECRET = "pąss €";

        var encrypted = await Run(SECRET, "encrypt");
        encrypted.ExitCode.Should().Be(0, encrypted.Error);
        new SequrusCipher(_key).Decrypt(encrypted.Output.Trim()).Should().Be(SECRET);

        var decrypted = await Run(encrypted.Output, "decrypt");

        decrypted.ExitCode.Should().Be(0, decrypted.Error);
        decrypted.Output.Should().Be(SECRET + Environment.NewLine);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Reencrypt_KeepsNonAsciiTextUnchanged()
    {
        var token = new SequrusCipher(_key).Encrypt("secret");

        var result = await Run($"{{\"Note\": \"ąčę €\", \"Db\": \"{token}\"}}", "reencrypt");

        result.ExitCode.Should().Be(0, result.Error);
        new SequrusCipher(_key).DecryptConnectionString(result.Output).Should().Be("{\"Note\": \"ąčę €\", \"Db\": \"secret\"}");
    }

    [Theory]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    [InlineData("'")]
    [InlineData("\"")]
    [InlineData("\n")]
    public async Task Reencrypt_TokenAfterJsonEscape_IsRewritten(string before)
    {
        // System.Text.Json writes the quotes as \u0027 and \u0022, so a digit stands before the token in the raw file.
        var oldKey = SequrusKey.Generate();
        var json = JsonSerializer.Serialize($"Password={before}{new SequrusCipher(oldKey).Encrypt("secret")}");

        var result = await Run(json, "reencrypt", keyList: $"{_key},{oldKey}");

        result.ExitCode.Should().Be(0, result.Error);
        new SequrusCipher(_key).DecryptConnectionString(JsonSerializer.Deserialize<string>(result.Output)!).Should().Be($"Password={before}secret");
    }

    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    public async Task Reencrypt_Utf16Input_FailsInsteadOfPassingOldTokensThrough()
    {
        // ASCII text in UTF-16 is ASCII bytes and zero bytes, so it survives the UTF-8 stdin of the helper.
        var utf16 = Encoding.Latin1.GetString(Encoding.Unicode.GetBytes(new SequrusCipher(_key).Encrypt("secret")));

        var result = await Run(utf16, "reencrypt");

        result.ExitCode.Should().Be(1);
        result.Output.Should().BeEmpty();
        result.Error.Should().Contain("UTF-16");
    }

    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Priority", "High")]
    public async Task Encrypt_InvalidUtf8ViaStdin_FailsInsteadOfChangingTheSecret()
    {
        var result = await Run("pàss", "encrypt", stdinEncoding: Encoding.Latin1);

        result.ExitCode.Should().Be(1);
        result.Output.Should().BeEmpty();
        result.Error.Should().Contain("not valid UTF-8");
    }

    [Theory]
    [Trait("Category", "Integration")]
    [InlineData("")]
    [InlineData("\n")]
    public async Task Encrypt_EmptySecret_ExitsWithOne(string stdin)
    {
        var result = await Run(stdin, "encrypt");

        result.ExitCode.Should().Be(1);
        result.Output.Should().BeEmpty();
        result.Error.Should().Contain("empty");
    }

    private async Task<(int ExitCode, string Output, string Error)> Run(
        string stdin, string command, string? argument = null, string? keyList = null, Encoding? stdinEncoding = null)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            // Without these, Process uses the console code page on Windows.
            StandardInputEncoding = stdinEncoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        // The copy next to the tests sits with net10.0 dependencies (Optionus), so it must not run on an older installed runtime.
        foreach (var arg in new[] { "exec", "--roll-forward", "LatestMajor", Path.Combine(AppContext.BaseDirectory, "Sequrus.Cli.dll") })
        {
            psi.ArgumentList.Add(arg);
        }
        psi.ArgumentList.Add(command);
        if (argument is not null)
        {
            psi.ArgumentList.Add(argument);
        }

        psi.Environment[SequrusCipher.ENVIRONMENT_VARIABLE] = keyList ?? _key;

        using var process = Process.Start(psi)!;
        process.StandardInput.Write(stdin);
        process.StandardInput.Close();
        var ct = TestContext.Current.CancellationToken;
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var error = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        return (process.ExitCode, await output, await error);
    }
}
