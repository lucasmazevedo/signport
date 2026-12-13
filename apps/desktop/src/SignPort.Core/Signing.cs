// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>
/// Whether the operational host may sign. It stays closed while a mandatory gate of plan P2 is open: the
/// real A1 and A3 experiment of D3 (O-6), then the Windows 11 focus and PIN evidence of D4. Synthetic
/// evidence does not open it. There is no setting, variable or argument that does.
/// </summary>
public static class StageGates
{
    public static readonly bool OperationalSigning;
}

public static class SigningServices
{
    /// <summary>The pipeline over the real certificate store, keys and consume transport.</summary>
    public static SigningPipeline Create(
        TrustStore trust, IConsentPrompt consent, HostLog log, Func<SocketsHttpHandler> transport, string turnName = SigningTurn.SessionName)
    {
        ArgumentNullException.ThrowIfNull(trust);
        return new SigningPipeline(
            trust.Load,
            new CertificateCatalog(new UserCertificateStore(), TimeProvider.System),
            consent,
            new HttpConsumeClient(transport),
            new UserStoreSigningKeys(),
            SigningTurn.Named(turnName),
            TimeProvider.System,
            VerificationPolicy.Default,
            log);
    }
}
