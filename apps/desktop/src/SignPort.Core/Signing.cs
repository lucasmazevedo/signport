// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>
/// Whether the operational host may sign. It stays closed while a mandatory gate of plan P2 is open: the
/// real A1 and A3 experiment of D3, then the Windows 11 focus and PIN evidence of D4. Synthetic
/// evidence does not open it. There is no setting, variable or argument that does.
/// </summary>
public static class StageGates
{
    public static readonly bool OperationalSigning;
}

public static class SigningServices
{
    /// <summary>The Windows store, then the verified PKCS#11 modules, of which there are none.</summary>
    public static FallbackProvider Providers() =>
        new(new UserCertificateStore(), new UserStoreSigningKeys(), new Pkcs11Provider(Pkcs11Modules.Verified));

    /// <summary>The pipeline over the real providers and consume transport.</summary>
    public static SigningPipeline Create(
        TrustStore trust,
        FallbackProvider providers,
        IConsentPrompt consent,
        HostLog log,
        Func<SocketsHttpHandler> transport,
        string turnName = SigningTurn.SessionName)
    {
        ArgumentNullException.ThrowIfNull(trust);
        return new SigningPipeline(
            trust.Load,
            new CertificateCatalog(providers, TimeProvider.System),
            consent,
            new HttpConsumeClient(transport),
            providers,
            SigningTurn.Named(turnName),
            TimeProvider.System,
            VerificationPolicy.Default,
            log,
            new TrustReleaseGate(trust, TrustReleaseGate.Deadline));
    }
}
