using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace Sequrus.Configuration;

internal sealed class SequrusConfigurationSource(IReadOnlyList<IConfigurationSource> inner, ISequrus? sequrus) : IConfigurationSource
{
    public IConfigurationProvider Build(IConfigurationBuilder builder)
    {
        var innerBuilder = new ConfigurationBuilder();
        foreach (var (key, value) in builder.Properties)
        {
            innerBuilder.Properties[key] = value;
        }

        foreach (var source in inner)
        {
            innerBuilder.Add(source);
        }

        return new SequrusConfigurationProvider(innerBuilder.Build(), sequrus ?? Sq.Current);
    }
}

internal sealed class SequrusConfigurationProvider : ConfigurationProvider, IDisposable
{
    private readonly IConfigurationRoot _inner;
    private readonly ISequrus _sequrus;
    private readonly IDisposable _reloadSubscription;
    private bool _loaded;

    public SequrusConfigurationProvider(IConfigurationRoot inner, ISequrus sequrus)
    {
        _inner = inner;
        _sequrus = sequrus;
        _reloadSubscription = ChangeToken.OnChange(_inner.GetReloadToken, () =>
        {
            try
            {
                DecryptAll();
            }
            catch (CryptographicException)
            {
                // A bad value in an edited file must not crash the watcher thread: keep the last good data.
                return;
            }

            OnReload();
        });
    }

    public override void Load()
    {
        // The first call follows Build(), which has just loaded the sources; later calls come from IConfigurationRoot.Reload().
        if (_loaded)
        {
            foreach (var provider in _inner.Providers)
            {
                provider.Load();
            }
        }

        _loaded = true;
        DecryptAll();
    }

    public override void Set(string key, string? value)
    {
        var decrypted = DecryptValue(key, value);

        // The next DecryptAll() replaces Data, so the wrapped sources must hold the value too.
        // The setter of a root without providers throws.
        if (_inner.Providers.Any())
        {
            _inner[key] = value;
        }

        base.Set(key, decrypted);
    }

    private void DecryptAll()
    {
        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in _inner.AsEnumerable())
        {
            data[key] = DecryptValue(key, value);
        }

        Data = data;
    }

    private string? DecryptValue(string key, string? value)
    {
        try
        {
            return value is null ? null : _sequrus.DecryptConnectionString(value);
        }
        catch (CryptographicException ex)
        {
            // The configuration key name is not secret; the value is never included.
            throw new CryptographicException($"Configuration value '{key}' cannot be decrypted.", ex);
        }
    }

    public void Dispose()
    {
        _reloadSubscription.Dispose();
        (_inner as IDisposable)?.Dispose();
    }
}
