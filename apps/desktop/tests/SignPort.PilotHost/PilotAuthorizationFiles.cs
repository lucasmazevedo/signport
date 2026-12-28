// SPDX-License-Identifier: GPL-3.0-or-later
// The private half of the pilot's authorization for one real certificate (ADR-0025), on the maintainer's Windows only.
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SignPort.PilotHost;

/// <summary>
/// The secret, protected by DPAPI for this Windows user, and the mark of the one signature it allows. No command prints
/// the secret, takes it as an argument or writes it to a log.
/// </summary>
internal sealed class PilotAuthorizationFiles(string directory) : IPilotAuthorizationStore
{
    private const int MaxBytes = 4096;
    private static readonly byte[] Purpose = "signport-pilot-v2"u8.ToArray();

    private readonly string secret = Path.Combine(directory, "authorization.dat");
    private readonly string spent = Path.Combine(directory, "authorization.spent");

    public bool Exists => File.Exists(secret) || File.Exists(spent);

    /// <summary>A new secret, never over another one, and what the reviewed commit has to say for it.</summary>
    public string Create(X509Certificate2 certificate, string machine, DateTimeOffset until)
    {
        byte[] made = RandomNumberGenerator.GetBytes(PilotAuthorization.SecretBytes);
        try
        {
            string commitment = PilotAuthorization.Commit(made, certificate.RawData, machine, until);
            byte[] kept = ProtectedData.Protect(made, Purpose, DataProtectionScope.CurrentUser);
            using var file = new FileStream(secret, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(kept);
            file.Flush(flushToDisk: true);
            return commitment;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(made);
        }
    }

    public byte[]? Secret()
    {
        var file = new FileInfo(secret);
        return file.Exists && file.Length <= MaxBytes
            ? ProtectedData.Unprotect(File.ReadAllBytes(secret), Purpose, DataProtectionScope.CurrentUser)
            : null;
    }

    public bool Spent() => File.Exists(spent);

    public bool Spend()
    {
        try
        {
            using var file = new FileStream(spent, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Flush(flushToDisk: true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public void Return() => File.Delete(spent);
}
