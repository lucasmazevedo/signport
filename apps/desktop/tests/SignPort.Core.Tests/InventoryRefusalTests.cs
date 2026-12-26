// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using SignPort.Core;
using SignPort.Cryptography;

namespace SignPort.Core.Tests;

/// <summary>
/// Decision O-1 of ADR-0021: the distribution host does not serve the legacy certificate inventory to a browser. The refusal is a
/// choice of each executable's composition, not a restriction of the shared dispatcher: hosts that compose a catalog (the test host,
/// the probes, the separate hardware acceptance host) keep serving it. The frozen protocol 1 files are unchanged.
/// </summary>
public sealed class InventoryRefusalTests
{
    private static readonly HostIdentity Identity = new("0.1.0-dev", "windows-x64");
    private static readonly string Fingerprint = new('a', 64);

    private static string Handle(Dispatcher dispatcher, string action, string payload, string protocol) =>
        Encoding.UTF8.GetString(dispatcher.Handle(Encoding.UTF8.GetBytes(TestData.Request(action, payload, protocol))));

    private static Dispatcher Refusing() => new(Identity, new HostLog(Stream.Null), inventory: InventoryAccess.Refused);

    private static JsonElement Error(string answer)
    {
        using JsonDocument document = JsonDocument.Parse(answer);
        return document.RootElement.GetProperty("error").Clone();
    }

    [Theory]
    [InlineData("listCertificates", "{}", "1")]
    [InlineData("readCertificate", "{\"certificateSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", "1")]
    public void The_legacy_inventory_actions_are_refused_with_ORIGIN_DENIED_in_protocol_1(string action, string payload, string protocol)
    {
        string answer = Handle(Refusing(), action, payload, protocol);

        JsonElement error = Error(answer);
        Assert.Equal("ORIGIN_DENIED", error.GetProperty("code").GetString());
        Assert.False(error.GetProperty("retryable").GetBoolean());
        Assert.Equal("The certificate inventory is not available to a browser.", error.GetProperty("message").GetString());
        Assert.DoesNotContain("result", answer, StringComparison.Ordinal);
        Assert.Contains("\"protocol\":1", answer, StringComparison.Ordinal);
    }

    [Fact]
    public void And_in_protocol_2_when_the_host_negotiates_it()
    {
        using var world = new TrustWorldForInventory();
        Dispatcher dual = world.Dispatcher();

        foreach ((string action, string payload) in new[] { ("listCertificates", "{}"), ("readCertificate", $$"""{"certificateSha256":"{{Fingerprint}}"}""") })
        {
            string answer = Handle(dual, action, payload, "2");

            Assert.Equal("ORIGIN_DENIED", Error(answer).GetProperty("code").GetString());
            Assert.Contains("\"protocol\":2", answer, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_refused_actions_are_listed_nowhere()
    {
        using var world = new TrustWorldForInventory();
        Dispatcher dual = world.Dispatcher();

        string version = Handle(dual, "getVersion", "{}", "1");
        string capabilities = Handle(dual, "getCapabilities", "{}", "2");

        foreach (string text in new[] { version, capabilities })
        {
            Assert.DoesNotContain("listCertificates", text, StringComparison.Ordinal);
            Assert.DoesNotContain("readCertificate", text, StringComparison.Ordinal);
        }

        // The frozen protocol 1 schema needs a non-empty subset of its actions, and this is one.
        using JsonDocument parsed = JsonDocument.Parse(version);
        Assert.Equal(["getVersion", "getCapabilities"], parsed.RootElement.GetProperty("result").GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact]
    public void A_host_that_composes_a_catalog_keeps_serving_it_and_one_cannot_be_both()
    {
        var served = new Dispatcher(Identity, new HostLog(Stream.Null), new CertificateCatalog(new EmptyStore(), TimeProvider.System));

        Assert.Contains("\"certificates\":[]", Handle(served, "listCertificates", "{}", "1"), StringComparison.Ordinal);
        Assert.Contains("\"listCertificates\"", Handle(served, "getVersion", "{}", "1"), StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => new Dispatcher(
            Identity, new HostLog(Stream.Null), new CertificateCatalog(new EmptyStore(), TimeProvider.System), inventory: InventoryAccess.Refused));
    }

    [Fact]
    public void A_host_without_a_catalog_and_without_the_refusal_still_answers_unavailable()
    {
        var bare = new Dispatcher(Identity, new HostLog(Stream.Null));

        Assert.Equal("DRIVER_UNAVAILABLE", Error(Handle(bare, "listCertificates", "{}", "1")).GetProperty("code").GetString());
    }

    [Fact]
    public void Other_actions_are_not_affected_by_the_refusal()
    {
        string capabilities = Handle(Refusing(), "getCapabilities", "{}", "1");

        Assert.Contains("\"success\":true", capabilities, StringComparison.Ordinal);
        Assert.Contains("DRIVER_UNAVAILABLE", Handle(Refusing(), "signHash", SignHashPayload, "1"), StringComparison.Ordinal);
    }

    private const string SignHashPayload = """
        {"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZS1ub3QtdmFsaWQ"}
        """;

    private sealed class EmptyStore : ICertificateStore
    {
        public IReadOnlyList<PublicCertificate> WithPrivateKey() => [];

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [];
    }

    /// <summary>A dispatcher that negotiates protocol 2 (trust actions composed) and refuses the inventory.</summary>
    private sealed class TrustWorldForInventory : IDisposable, ITrustRemovalPrompt
    {
        private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-inventory-" + Guid.NewGuid().ToString("N"));

        public Dispatcher Dispatcher() => new(
            Identity, new HostLog(Stream.Null), trust: new TrustActions(new Security.TrustStore(directory), this, new HostLog(Stream.Null)), inventory: InventoryAccess.Refused);

        public bool Confirm(TrustRemovalRequest request, CancellationToken cancel) => false;

        public void Dispose()
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }
}
