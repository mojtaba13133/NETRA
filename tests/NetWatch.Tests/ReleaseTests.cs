using System.IO;
using System.Text.Json;
using Xunit;

namespace NetWatch.Tests;

public sealed class ReleaseTests : IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("netra-profile-");
    private string Profile => Path.Combine(folder.FullName, "settings.json");
    private string Secrets => new CredentialVault(Profile).FilePath;

    public void Dispose() => folder.Delete(true);

    private static Settings Fixture() => new()
    {
        VirusTotalApiKey = "sample-virus-key", AbuseIpDbApiKey = "sample-abuse-key",
        IpDbApiKey = "sample-ip-key", FeedKey = "sample-feed-key", HecToken = "sample-hec-token"
    };

    private static void CheckKeys(Settings s)
    {
        var expected = Fixture();
        Assert.Equal(expected.VirusTotalApiKey, s.VirusTotalApiKey);
        Assert.Equal(expected.AbuseIpDbApiKey, s.AbuseIpDbApiKey);
        Assert.Equal(expected.IpDbApiKey, s.IpDbApiKey);
        Assert.Equal(expected.FeedKey, s.FeedKey);
        Assert.Equal(expected.HecToken, s.HecToken);
    }

    [Fact]
    public void FreshProfileUsesEnglishAndUpdatesKeepExplicitLanguagePreferences()
    {
        var store = new SettingsStore(Profile);
        Assert.Equal("en", store.Current.UiLanguage);
        var preferences = store.Current.Copy();
        preferences.UiLanguage = "ar";
        store.Save(preferences);
        Assert.Equal("ar", new SettingsStore(Profile).Current.UiLanguage);
    }

    [Fact]
    public void NewInstallAndPreferenceResetKeepAllFiveCredentials()
    {
        var store = new SettingsStore(Profile);
        store.Save(Fixture());
        Assert.DoesNotContain("sample-", File.ReadAllText(Profile));
        Assert.DoesNotContain("sample-", File.ReadAllText(Secrets));
        Assert.DoesNotContain("KeyProtected", File.ReadAllText(Profile));
        CheckKeys(new SettingsStore(Profile).Current);
        File.Delete(Profile);
        CheckKeys(new SettingsStore(Profile).Current);
        var reopened = new SettingsStore(Profile);
        var change = reopened.Current.Copy();
        change.FeedKey = "";
        reopened.Save(change);
        var next = new SettingsStore(Profile).Current;
        Assert.Empty(next.FeedKey);
        Assert.Equal(Fixture().HecToken, next.HecToken);
    }

    [Fact]
    public void RebrandPreservesTheExistingEncryptedProfile()
    {
        new SettingsStore(Profile).Save(Fixture());
        string old = File.ReadAllText(Secrets).Replace("NETRA.DPAPI.1\n", "Radbin.DPAPI.1\n");
        File.WriteAllText(Secrets, old);
        var store = new SettingsStore(Profile);
        CheckKeys(store.Current);
        Assert.Equal(old, File.ReadAllText(Secrets));
        var change = store.Current.Copy();
        change.FeedKey = "replacement";
        store.Save(change);
        Assert.StartsWith("NETRA.DPAPI.1\n", File.ReadAllText(Secrets));
        Assert.Equal("replacement", new SettingsStore(Profile).Current.FeedKey);
    }

    [Fact]
    public void FirstLaunchMigratesLegacySettingsWithoutExportingKeys()
    {
        var s = Fixture();
        File.WriteAllText(Profile, JsonSerializer.Serialize(new
        {
            s.VirusTotalApiKey, UiLanguage = "fa",
            AbuseIpDbApiKeyProtected = SettingsCrypto.Protect(s.AbuseIpDbApiKey),
            IpDbApiKeyProtected = SettingsCrypto.Protect(s.IpDbApiKey),
            FeedKeyProtected = SettingsCrypto.Protect(s.FeedKey),
            HecTokenProtected = SettingsCrypto.Protect(s.HecToken)
        }));
        var store = new SettingsStore(Profile);
        Assert.False(store.CredentialError);
        CheckKeys(store.Current);
        Assert.Equal("fa", store.Current.UiLanguage);
        Assert.DoesNotContain("sample-", File.ReadAllText(Profile));
        Assert.DoesNotContain("KeyProtected", File.ReadAllText(Profile));
        Assert.DoesNotContain("sample-", Monitoring.CollectorInstall.SerializeConfig(store.Current));
        Assert.DoesNotContain("sample-", JsonSerializer.Serialize(App.Snapshot(store.Current)));
        CheckKeys(new SettingsStore(Profile).Current);
    }

    [Fact]
    public void CorruptCiphertextCannotBeSilentlyOverwritten()
    {
        File.WriteAllText(Secrets, "NETRA.DPAPI.1\ninvalid");
        var store = new SettingsStore(Profile);
        Assert.True(store.CredentialError);
        Assert.Throws<InvalidDataException>(() => store.Save(Fixture()));
        Assert.Equal("NETRA.DPAPI.1\ninvalid", File.ReadAllText(Secrets));
        Assert.Empty(folder.GetFiles("*.tmp"));
    }

    [Fact]
    public void UnreadableLegacyProtectionPreservesTheOriginalProfile()
    {
        const string data = """{"FeedKeyProtected":"invalid"}""";
        File.WriteAllText(Profile, data);
        var store = new SettingsStore(Profile);
        Assert.True(store.CredentialError);
        Assert.Throws<InvalidDataException>(() => store.Save(Fixture()));
        Assert.Equal(data, File.ReadAllText(Profile));
        Assert.False(File.Exists(Secrets));
    }

    [Fact]
    public void TwoEditorsCannotReplaceARecentlyChangedKey()
    {
        var first = new SettingsStore(Profile);
        first.Save(Fixture());
        var second = new SettingsStore(Profile);
        first.Current.HecToken = "new-value";
        first.Save(first.Current);
        second.Current.FeedKey = "changed";
        Assert.Throws<IOException>(() => second.Save(second.Current));
        Assert.Equal("new-value", new SettingsStore(Profile).Current.HecToken);
        Assert.Empty(folder.GetFiles("*.lock"));
    }

    [Fact]
    public void ThemesHaveStableUniqueNamesAndFallbacks()
    {
        Assert.Equal(7, Theme.All.Select(p => p.Id).Distinct().Count());
        Assert.Equal("atlas", Theme.Resolve(null).Id);
        Assert.Equal("atlas", Theme.Resolve("retired").Id);
        Assert.True(Theme.Resolve("day").Light);
        Assert.All(Theme.All, p =>
        {
            Assert.NotEmpty(p.Persian);
            Assert.NotEmpty(p.Arabic);
            Assert.NotEqual(p.Background, p.Accent);
        });
    }
}
