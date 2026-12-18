// SPDX-License-Identifier: GPL-3.0-or-later
// A raw TLS server on loopback, so that tests see exactly what reaches the wire.
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>One received request: its head and body as sent.</summary>
internal sealed record Exchange(string Head, string Body);

internal sealed class WireHub : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource stop = new();
    private readonly X509Certificate2 authority;
    private readonly X509Certificate2 server;
    private int connections;

    public WireHub(string host = "a.example.invalid")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var rootKey = RSA.Create(2048);
        var root = new CertificateRequest("CN=SignPort Test Root " + Guid.NewGuid(), rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        root.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        authority = root.CreateSelfSigned(now.AddDays(-1), now.AddDays(2));

        using var leafKey = RSA.Create(2048);
        var leaf = new CertificateRequest("CN=" + host, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        leaf.CertificateExtensions.Add(names.Build());
        leaf.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using X509Certificate2 issued = leaf.Create(authority, now.AddHours(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(8));
        using X509Certificate2 withKey = issued.CopyWithPrivateKey(leafKey);

        // SChannel does not serve with an ephemeral key, so the pair is loaded again.
        server = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        listener.Start();
        _ = Task.Run(Accept);
    }

    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    public int Connections => Volatile.Read(ref connections);

    public List<Exchange> Requests { get; } = [];

    /// <summary>
    /// Waits until the server has recorded a request. A client that gave up (its deadline) before it
    /// sent anything leaves <see cref="Requests"/> empty; this tells that case apart from a request
    /// that was never made once, instead of asserting on a collection that is still empty.
    /// </summary>
    public bool WaitForRequest(TimeSpan limit)
    {
        DateTime end = DateTime.UtcNow + limit;
        while (DateTime.UtcNow < end)
        {
            lock (Requests)
            {
                if (Requests.Count > 0)
                {
                    return true;
                }
            }

            Thread.Sleep(10);
        }

        lock (Requests)
        {
            return Requests.Count > 0;
        }
    }

    /// <summary>Writes the answer; the connection is closed when it returns.</summary>
    public Func<Stream, Exchange, CancellationToken, Task> Answer { get; set; } = (stream, _, cancel) => Reply(stream, 200, "{}", cancel);

    /// <summary>Close after the head, before reading the body.</summary>
    public bool DropBeforeBody { get; set; }

    public static Task Reply(Stream stream, int status, string body, CancellationToken cancel, string headers = "", string type = "application/json")
    {
        int length = Encoding.UTF8.GetByteCount(body);
        return Raw(stream, $"HTTP/1.1 {status} X\r\nContent-Type: {type}\r\nContent-Length: {length}\r\n{headers}\r\n{body}", cancel);
    }

    public static async Task Raw(Stream stream, string text, CancellationToken cancel)
    {
        await stream.WriteAsync(Encoding.UTF8.GetBytes(text), cancel);
        await stream.FlushAsync(cancel);
    }

    /// <summary>The product transport, routed here and trusting this test authority only; nothing else is changed.</summary>
    public SocketsHttpHandler Transport()
    {
        SocketsHttpHandler handler = Trusting();
        handler.UseProxy = false;
        handler.ConnectCallback = async (_, cancel) =>
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await socket.ConnectAsync(IPAddress.Loopback, Port, cancel);
            return new NetworkStream(socket, ownsSocket: true);
        };
        return handler;
    }

    public SocketsHttpHandler Trusting()
    {
        SocketsHttpHandler handler = TrustProvisioner.CreateHandler();
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        policy.CustomTrustStore.Add(authority);
        handler.SslOptions.CertificateChainPolicy = policy;
        return handler;
    }

    public void Dispose()
    {
        stop.Cancel();
        listener.Stop();
        authority.Dispose();
        server.Dispose();
    }

    private async Task Accept()
    {
        while (!stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(stop.Token);
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }

            Interlocked.Increment(ref connections);
            _ = Task.Run(() => Serve(client));
        }
    }

    private async Task Serve(TcpClient client)
    {
        try
        {
            using (client)
            {
                using var tls = new SslStream(client.GetStream());
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = server }, stop.Token);
                var head = new List<byte>();
                var one = new byte[1];
                while (!Encoding.ASCII.GetString([.. head]).EndsWith("\r\n\r\n", StringComparison.Ordinal))
                {
                    if (await tls.ReadAsync(one, stop.Token) == 0)
                    {
                        return;
                    }

                    head.Add(one[0]);
                }

                string text = Encoding.ASCII.GetString([.. head]);
                if (DropBeforeBody)
                {
                    lock (Requests)
                    {
                        Requests.Add(new Exchange(text, ""));
                    }

                    return;
                }

                string? header = text.Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                var body = new byte[header is null ? 0 : int.Parse(header[15..], System.Globalization.CultureInfo.InvariantCulture)];
                await tls.ReadExactlyAsync(body, stop.Token);
                var exchange = new Exchange(text, Encoding.UTF8.GetString(body));
                lock (Requests)
                {
                    Requests.Add(exchange);
                }

                await Answer(tls, exchange, stop.Token);
            }
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException or ObjectDisposedException)
        {
            // The client gave up, or did not accept the certificate.
        }
    }
}
