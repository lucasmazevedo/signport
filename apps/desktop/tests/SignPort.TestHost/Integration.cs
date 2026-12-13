// SPDX-License-Identifier: GPL-3.0-or-later
// Test code only: the product pipeline, trust provisioning and providers with scripted consent, for the
// integration run against a real Hub and Engine. Never referenced by src/.
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.TestHost;

internal static class Integration
{
    public const string TokenLabel = "signport-integration";

    /// <summary>softhsm-setup &lt;key.pem&gt; &lt;leaf.der&gt; &lt;issuer.der&gt;...: the synthetic signer of the Engine in a token.</summary>
    public static int SetUpToken(string[] arguments)
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(arguments[0]));
        using SoftHsmToken token = SoftHsmToken.Create(TokenLabel, key, File.ReadAllBytes(arguments[1]),
            arguments.Skip(2).Select(File.ReadAllBytes));
        return 0;
    }

    /// <summary>userstore-setup &lt;key.pem&gt; &lt;leaf.der&gt;: the same signer in the store of the running user.</summary>
    public static int SetUpStore(string[] arguments)
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(arguments[0]));
        using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(arguments[1]));
        using X509Certificate2 withKey = leaf.CopyWithPrivateKey(key);
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(withKey);
        return 0;
    }

    /// <summary>trust &lt;directory&gt; trust add ...: the product command line over the product transport.</summary>
    public static int Trust(string[] arguments) => TrustCommandLine.RunAsync(
        arguments[1..], new TrustStore(arguments[0]), TrustProvisioner.CreateHandler, Console.Out, new HostLog(Console.OpenStandardError()))
        .GetAwaiter().GetResult();

    /// <summary>
    /// serve &lt;trust directory&gt; &lt;pkcs11|userstore&gt; &lt;consent&gt; &lt;record file&gt;: one browser session. Consent is
    /// "approve", "decline", "expire" or "barrier:&lt;path&gt;" (approve once that file exists).
    /// </summary>
    public static int Serve(string[] arguments, StandardStreams streams, HostLog log, HostIdentity identity)
    {
        string provider = arguments[1];
        FallbackProvider providers;
        IDisposable? login = null;
        if (provider == "pkcs11")
        {
            string module = Environment.GetEnvironmentVariable("SIGNPORT_SOFTHSM_MODULE")!;

            // SoftHSM has no protected authentication path: this test process logs in, the product code cannot.
            login = SoftHsmToken.LoginTo(TokenLabel);
            providers = new FallbackProvider(new NoStore(), new UserStoreSigningKeys(),
                new Pkcs11Provider([new Pkcs11Module(module, [SoftHsmToken.Model], SessionAuthenticatedByCaller: true)]));
        }
        else
        {
            providers = SigningServices.Providers();
        }

        using (login)
        using (providers)
        {
            SigningPipeline signer = SigningServices.Create(
                new TrustStore(arguments[0]), providers, new ScriptedConsent(arguments[2], arguments[3]), log,
                TrustProvisioner.CreateHandler, "signport-integration-" + Guid.NewGuid().ToString("N"));
            var dispatcher = new Dispatcher(
                identity, log, new CertificateCatalog(providers, TimeProvider.System), signer, provider == "pkcs11");
            return HostSession.Run(streams.Input, streams.Output, true, dispatcher, log);
        }
    }

    private sealed class NoStore : ICertificateStore
    {
        public IReadOnlyList<PublicCertificate> WithPrivateKey() => [];

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [];
    }

    private sealed class ScriptedConsent(string decision, string record) : IConsentPrompt
    {
        /// <summary>Two hosts may record at once; an unlocked append would overwrite the other's line.</summary>
        private void Append(string line)
        {
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    using var file = new FileStream(record, FileMode.Append, FileAccess.Write, FileShare.None);
                    file.Write(System.Text.Encoding.UTF8.GetBytes(line));
                    return;
                }
                catch (IOException) when (attempt < 500)
                {
                    Thread.Sleep(10);
                }
            }
        }

        public IConsentSession? Confirm(ConsentRequest request, CancellationToken cancel)
        {
            Append($"{request.Installation.Issuer}\t{request.Installation.InstanceId}\t{request.Manifest.DocumentSha256}\n");
            if (decision == "decline")
            {
                return null;
            }

            if (decision == "expire")
            {
                // Approval after the expiry and the tolerated clock skew: the pipeline must refuse by itself.
                DateTimeOffset late = request.ExpiresAt.AddSeconds(VerificationPolicy.Default.ClockSkewSeconds + 1);
                while (DateTimeOffset.UtcNow < late)
                {
                    Thread.Sleep(200);
                }
            }

            if (decision.StartsWith("barrier:", StringComparison.Ordinal))
            {
                string barrier = decision["barrier:".Length..];
                var waited = Stopwatch.StartNew();
                while (!File.Exists(barrier) && waited.Elapsed < TimeSpan.FromSeconds(60))
                {
                    Thread.Sleep(20);
                }
            }

            return new Approval();
        }

        private sealed class Approval : IConsentSession
        {
            public nint WindowHandle => 0;

            public bool Withdrawn => false;

            public void Dispose()
            {
            }
        }
    }
}
