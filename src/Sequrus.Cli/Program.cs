using System.Security.Cryptography;
using System.Text;
using Optionus;
using Sequrus;

const string KEY_NOTE = "SEQURUS_KEY holds one key or a comma-separated list \"newKey,oldKey\"; the first key encrypts.";
const string SECRET_NOTE = "Secrets are never taken from arguments (they would stay in shell history and process lists): "
    + "they are read from a hidden prompt, or from stdin when redirected.";

// Redirected streams use UTF-8, not the console encodings: on Windows those are the OEM code page,
// which would change non-ASCII secrets on the way in and decrypted text on the way out.
var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
if (Console.IsOutputRedirected)
{
    Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true });
}

var usePassword = false;
string? salt = null;

var suite = new CommandSet("sequrus")
{
    "usage: sequrus COMMAND [OPTIONS]",
    "",
    KEY_NOTE,
    SECRET_NOTE,
    "",
    new Command("keygen", "Print a new random key, or derive one from a password (PBKDF2-SHA256)")
    {
        Options = new OptionSet
        {
            "usage: sequrus keygen [--password [--salt=SALT]]",
            "",
            { "p|password", "derive the key from a password read from the prompt or stdin", v => usePassword = v != null },
            { "s|salt=", "base64 {SALT} to derive the same key again; a new salt is generated when omitted", v => salt = v },
        },
        Run = rest =>
        {
            NoArguments(rest);
            if (!usePassword)
            {
                if (salt is not null)
                {
                    throw new OptionException("--salt requires --password.", "salt");
                }

                Console.WriteLine(SequrusKey.Generate());
                return;
            }

            var saltBytes = salt is null ? SequrusKey.GenerateSalt() : Convert.FromBase64String(salt);
            var key = SequrusKey.DeriveFromPassword(ReadSecret("Password: ", confirm: true), saltBytes);
            Console.WriteLine($"key:  {key}");
            Console.WriteLine($"salt: {Convert.ToBase64String(saltBytes)}");
        },
    },
    new Command("encrypt", "Encrypt a secret with the first key of SEQURUS_KEY")
    {
        Options = new OptionSet { "usage: sequrus encrypt", "", SECRET_NOTE },
        Run = rest =>
        {
            NoArguments(rest);
            var cipher = SequrusCipher.FromEnvironment();
            var secret = ReadSecret("Secret: ", confirm: true);
            if (secret.Length == 0)
            {
                // Usually a failed command before the pipe; a token for an empty string would hide it.
                throw new InvalidOperationException("The secret is empty; nothing was written.");
            }

            Console.WriteLine(cipher.Encrypt(secret));
        },
    },
    new Command("decrypt", "Decrypt an sq1: value")
    {
        Options = new OptionSet { "usage: sequrus decrypt", "", "The value is read from the prompt or stdin." },
        Run = rest =>
        {
            NoArguments(rest);
            Console.WriteLine(SequrusCipher.FromEnvironment().Decrypt(ReadSecret("Value: ").Trim()));
        },
    },
    new Command("reencrypt", "Re-encrypt every sq1: token from stdin with the first key, write the text to stdout")
    {
        Options = new OptionSet { "usage: sequrus reencrypt < input > output", "", KEY_NOTE },
        Run = rest =>
        {
            NoArguments(rest);
            var cipher = SequrusCipher.FromEnvironment();
            // Latin1 maps every byte to one char and back, so the text around the ASCII tokens passes through byte for byte,
            // whatever its encoding (UTF-8 with or without BOM, a legacy code page).
            using var input = new StreamReader(Console.OpenStandardInput(), Encoding.Latin1, detectEncodingFromByteOrderMarks: false);
            using var output = new StreamWriter(Console.OpenStandardOutput(), Encoding.Latin1);
            var text = input.ReadToEnd();
            // "sq1:" in UTF-16 bytes: the tokens would not be found and the old text would pass as re-encrypted.
            if (text.Contains("s\0q\0" + "1\0:", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The input is UTF-16; convert it to UTF-8 first. Nothing was written.");
            }

            output.Write(cipher.ReencryptFileText(text));
        },
    },
};

try
{
    return suite.Run(args);
}
catch (OptionException ex)
{
    Console.Error.WriteLine($"sequrus: {ex.Message}");
    Console.Error.WriteLine("Try `sequrus help' for more information.");
    return 2;
}
catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or ArgumentException or FormatException)
{
    // Messages from Sequrus never contain keys or plaintext.
    Console.Error.WriteLine($"error: {ex.Message}");
    return 1;
}

// Rejects stray arguments without echoing them: a stray argument may be a secret typed by mistake.
static void NoArguments(IEnumerable<string> rest)
{
    if (rest.Any())
    {
        throw new OptionException("Unexpected argument. " + SECRET_NOTE, "argument");
    }
}

// confirm: the hidden prompt asks twice, because a mistyped password gives a key that cannot be derived again.
static string ReadSecret(string prompt, bool confirm = false)
{
    if (Console.IsInputRedirected)
    {
        // Drop only the one trailing line break added by echo/heredoc; a secret may end with its own.
        using var reader = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true));
        string text;
        try
        {
            text = reader.ReadToEnd();
        }
        catch (DecoderFallbackException)
        {
            // Replacement characters would silently change the secret. The original message names the bytes, so it is not shown.
            throw new InvalidOperationException("The input is not valid UTF-8; nothing was written.");
        }

        return text.EndsWith("\r\n", StringComparison.Ordinal) ? text[..^2]
            : text.EndsWith('\n') ? text[..^1]
            : text;
    }

    var secret = ReadHidden(prompt);
    if (confirm && ReadHidden("Repeat: ") != secret)
    {
        throw new InvalidOperationException("The two entries do not match; nothing was written.");
    }

    return secret;
}

static string ReadHidden(string prompt)
{
    Console.Error.Write(prompt);
    var sb = new StringBuilder();
    while (true)
    {
        var k = Console.ReadKey(intercept: true);
        if (k.Key == ConsoleKey.Enter)
        {
            break;
        }

        if (k.Key == ConsoleKey.Backspace)
        {
            if (sb.Length > 0)
            {
                sb.Length--;
            }
        }
        else if (!char.IsControl(k.KeyChar))
        {
            sb.Append(k.KeyChar);
        }
    }

    Console.Error.WriteLine();
    return sb.ToString();
}
