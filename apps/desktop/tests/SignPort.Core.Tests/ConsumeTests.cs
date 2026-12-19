// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class ConsumeTests : IDisposable
{
    private const string Attempt = "01936f3c-0000-7000-8000-000000000004";
    private readonly Installation installation = new("a", "kid-a", "01936f3c-0000-7000-8000-0000000000aa");
    private readonly WireHub hub = new();
    private readonly SignHashCommand command;
    private readonly AuthorizationClaims claims;

    public ConsumeTests()
    {
        JsonNode node = installation.Claims(new string('a', 64));
        command = installation.Command(node);
        using JsonDocument document = JsonDocument.Parse(node.ToJsonString());
        Assert.True(AuthorizationSchemas.TryReadClaims(document.RootElement, out AuthorizationClaims? read));
        claims = read!;
    }

    public void Dispose()
    {
        installation.Dispose();
        hub.Dispose();
    }

    private Uri Endpoint => installation.Record.ConsumeEndpoint;

    private string Consumed(string? attempt = null, string? jti = null, string status = "consumed") =>
        $$"""{"authorization_id":"01936f3c-0000-7000-8000-0000000000cc","attempt_id":"{{attempt ?? Attempt}}","jti":"{{jti ?? claims.Jti}}","status":"{{status}}","consumed_at":"2026-12-13T12:00:00Z"}""";

    private static string Error(string code) =>
        $$"""{"code":"{{code}}","message":"SENTINEL","correlation_id":"01936f3c-0000-7000-8000-0000000000dd","retryable":true}""";

    [Fact]
    public void A_confirmed_consumption_is_one_request_with_the_four_values()
    {
        hub.Answer = (stream, _, cancel) => WireHub.Reply(stream, 200, Consumed(), cancel);

        Assert.Equal(ConsumeOutcome.Consumed, Consume());

        Exchange sent = Assert.Single(hub.Requests);
        Assert.Equal(1, hub.Connections);
        Assert.StartsWith("POST /api/v1/local/authorizations/consume HTTP/1.1\r\n", sent.Head, StringComparison.Ordinal);
        Assert.Contains("Host: a.example.invalid\r\n", sent.Head, StringComparison.Ordinal);
        foreach (string absent in (string[])["Authorization:", "Cookie:", "Expect:", "traceparent:", "Transfer-Encoding:"])
        {
            Assert.DoesNotContain(absent, sent.Head, StringComparison.OrdinalIgnoreCase);
        }

        JsonObject body = JsonNode.Parse(sent.Body)!.AsObject();
        Assert.Equal(
            ["authorization", "attempt_id", "certificate_sha256", "signed_attributes_digest_b64"], body.Select(m => m.Key));
        Assert.Equal(command.Authorization, (string)body["authorization"]!);
    }

    [Theory]
    [InlineData("attempt")]
    [InlineData("jti")]
    [InlineData("status")]
    [InlineData("extra member")]
    [InlineData("not json")]
    [InlineData("content type")]
    [InlineData("too large")]
    [InlineData("duplicate member")]
    [InlineData("201")]
    public void A_200_that_is_not_about_this_authorization_is_ambiguous(string defect)
    {
        string body = defect switch
        {
            "attempt" => Consumed(attempt: "01936f3c-0000-7000-8000-0000000000ff"),
            "jti" => Consumed(jti: "01936f3c-0000-7000-8000-0000000000ff"),
            "status" => Consumed(status: "issued"),
            "extra member" => Consumed().Insert(1, "\"note\":1,"),
            "not json" => "consumed",
            "too large" => Consumed() + new string(' ', 16_385),
            "duplicate member" => Consumed().Insert(1, "\"status\":\"consumed\","),
            _ => Consumed(),
        };
        hub.Answer = (stream, _, cancel) => WireHub.Reply(
            stream, defect == "201" ? 201 : 200, body, cancel, type: defect == "content type" ? "text/html" : "application/json");

        Assert.Equal(ConsumeOutcome.Failed, Consume());
        Assert.Single(hub.Requests);
    }

    [Theory]
    [InlineData(401, "AUTHORIZATION_INVALID", ConsumeOutcome.Invalid)]
    [InlineData(409, "REPLAY", ConsumeOutcome.Replay)]
    [InlineData(409, "AUTHORIZATION_REVOKED", ConsumeOutcome.Revoked)]
    [InlineData(409, "ATTEMPT_NOT_ACTIVE", ConsumeOutcome.Revoked)]
    [InlineData(410, "AUTHORIZATION_EXPIRED", ConsumeOutcome.Expired)]
    [InlineData(413, "PAYLOAD_TOO_LARGE", ConsumeOutcome.Failed)]
    [InlineData(422, "VALIDATION_FAILED", ConsumeOutcome.Failed)]
    [InlineData(429, "RATE_LIMITED", ConsumeOutcome.Failed)]
    [InlineData(503, "SERVICE_UNAVAILABLE", ConsumeOutcome.Failed)]
    [InlineData(500, "INTERNAL_ERROR", ConsumeOutcome.Failed)]
    [InlineData(401, "REPLAY", ConsumeOutcome.Failed)]
    [InlineData(503, "AUTHORIZATION_INVALID", ConsumeOutcome.Failed)]
    public void A_refusal_counts_only_with_a_declared_status_and_code(int status, string code, ConsumeOutcome expected)
    {
        hub.Answer = (stream, _, cancel) => WireHub.Reply(stream, status, Error(code), cancel, "Retry-After: 0\r\n");

        Assert.Equal(expected, Consume());
        Assert.Single(hub.Requests);
    }

    /// <summary>Whatever the server does, the request reaches the wire once.</summary>
    [Theory]
    [InlineData("redirect 302")]
    [InlineData("redirect 307")]
    [InlineData("basic challenge")]
    [InlineData("proxy challenge")]
    [InlineData("negotiate challenge")]
    [InlineData("close without response")]
    [InlineData("close before body")]
    [InlineData("truncated response")]
    [InlineData("late")]
    [InlineData("continue then nothing")]
    public void No_server_behaviour_causes_a_second_request(string behaviour)
    {
        hub.DropBeforeBody = behaviour == "close before body";
        hub.Answer = behaviour switch
        {
            "redirect 302" or "redirect 307" => (stream, _, cancel) => WireHub.Reply(
                stream, int.Parse(behaviour[^3..], System.Globalization.CultureInfo.InvariantCulture), "{}", cancel,
                "Location: https://a.example.invalid/elsewhere\r\n"),
            "basic challenge" => (stream, _, cancel) => WireHub.Reply(stream, 401, "{}", cancel, "WWW-Authenticate: Basic realm=\"x\"\r\n"),
            "proxy challenge" => (stream, _, cancel) => WireHub.Reply(stream, 407, "{}", cancel, "Proxy-Authenticate: Basic realm=\"x\"\r\n"),
            "negotiate challenge" => (stream, _, cancel) => WireHub.Reply(stream, 401, "{}", cancel, "WWW-Authenticate: NTLM\r\n"),
            "truncated response" => (stream, _, cancel) => WireHub.Raw(
                stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{", cancel),
            "late" => LateAnswer,
            "continue then nothing" => (stream, _, cancel) => WireHub.Raw(stream, "HTTP/1.1 100 Continue\r\n\r\n", cancel),
            _ => (_, _, _) => Task.CompletedTask,
        };

        // Only "late" is ended by the client's own deadline, so only it needs a short one, and then with
        // room to spare on a loaded runner: a deadline that expires before the request is sent ends in
        // Failed with nothing on the wire, which says nothing about a second request. Every other
        // behaviour ends by itself when the server closes, so its deadline is only a safety net.
        TimeSpan deadline = behaviour == "late" ? LateDeadline : TimeSpan.FromSeconds(30);
        ConsumeOutcome outcome = ConsumeOrFailed(deadline);
        Assert.True(
            hub.WaitForRequest(TimeSpan.FromSeconds(10)),
            "the server never recorded the request: the client gave up before sending it (test timing)");
        Thread.Sleep(300);

        Assert.Equal(ConsumeOutcome.Failed, outcome);
        Assert.Single(hub.Requests);
        Assert.Equal(1, hub.Connections);
    }

    private static readonly TimeSpan LateDeadline = TimeSpan.FromSeconds(5);

    /// <summary>
    /// When the "late" server answers. It must be after the client's deadline, so the client has given up and
    /// never reads the answer, and before the deadline that would result if the client ignored the one it was
    /// given (that deadline plus the default one: the mutant "consume deadline unused"), so that such a client
    /// does read it and the test fails. The middle of that window leaves the same margin on both sides; an answer
    /// at or after the end of the window cannot tell the two clients apart.
    /// </summary>
    private static readonly TimeSpan LateAnswerAfter = LateDeadline + (HttpConsumeClient.Deadline / 2);

    private async Task LateAnswer(Stream stream, Exchange exchange, CancellationToken cancel)
    {
        await Task.Delay(LateAnswerAfter, cancel);
        await WireHub.Reply(stream, 200, Consumed(), cancel);
    }

    /// <summary>A kept-alive connection is never reused, so no stale pooled connection can cause a resend.</summary>
    [Fact]
    public void Every_consumption_uses_its_own_connection()
    {
        hub.Answer = async (stream, _, cancel) =>
        {
            await WireHub.Reply(stream, 200, Consumed(), cancel);
            await Task.Delay(2000, cancel);
        };
        var client = new HttpConsumeClient(hub.Transport);

        Assert.Equal(ConsumeOutcome.Consumed, client.Consume(Endpoint, command, claims, TestContext.Current.CancellationToken));
        Assert.Equal(ConsumeOutcome.Consumed, client.Consume(Endpoint, command, claims, TestContext.Current.CancellationToken));

        Assert.Equal((2, 2), (hub.Requests.Count, hub.Connections));
    }

    [Fact]
    public void Cancellation_abandons_the_wait_without_a_second_request()
    {
        using var cancel = new CancellationTokenSource();
        hub.Answer = async (_, _, stop) =>
        {
            await cancel.CancelAsync();
            await Task.Delay(3000, stop);
        };

        Assert.ThrowsAny<OperationCanceledException>(() => new HttpConsumeClient(hub.Transport).Consume(Endpoint, command, claims, cancel.Token));
        Assert.Single(hub.Requests);
    }

    /// <summary>Platform trust only: a server whose authority is not trusted receives no request.</summary>
    [Fact]
    public void An_untrusted_server_certificate_sends_nothing()
    {
        SocketsHttpHandler Untrusting()
        {
            SocketsHttpHandler handler = hub.Transport();
            handler.SslOptions.CertificateChainPolicy = null;
            handler.SslOptions.CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck;
            return handler;
        }

        Assert.Throws<HttpRequestException>(() =>
            new HttpConsumeClient(Untrusting).Consume(Endpoint, command, claims, TestContext.Current.CancellationToken));
        Assert.Empty(hub.Requests);
    }

    [Fact]
    public void A_plain_http_endpoint_is_never_contacted()
    {
        var outcome = new HttpConsumeClient(hub.Transport).Consume(
            new Uri("http://a.example.invalid/api/v1/local/authorizations/consume"), command, claims, TestContext.Current.CancellationToken);

        Assert.Equal((ConsumeOutcome.Failed, 0), (outcome, hub.Connections));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Through_a_proxy_there_is_one_tunnel_and_no_credential(bool challenge)
    {
        using var proxy = new TcpListener(IPAddress.Loopback, 0);
        proxy.Start();
        var heads = new List<string>();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        Task serving = Proxy(proxy, challenge, heads, stop.Token);
        hub.Answer = (stream, _, cancel) => WireHub.Reply(stream, 200, Consumed(), cancel);
        SocketsHttpHandler Through()
        {
            SocketsHttpHandler handler = hub.Trusting();
            handler.Proxy = new WebProxy($"http://127.0.0.1:{((IPEndPoint)proxy.LocalEndpoint).Port}");
            return handler;
        }

        ConsumeOutcome outcome = await Task.Run(() => Attempted(new HttpConsumeClient(Through, TimeSpan.FromSeconds(5))), stop.Token);
        await Task.Delay(300, stop.Token);
        await stop.CancelAsync();
        await serving;

        Assert.Equal(challenge ? ConsumeOutcome.Failed : ConsumeOutcome.Consumed, outcome);
        string head = Assert.Single(heads);
        Assert.StartsWith("CONNECT a.example.invalid:443 HTTP/1.1", head, StringComparison.Ordinal);
        Assert.DoesNotContain("Proxy-Authorization", head, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(challenge ? 0 : 1, hub.Requests.Count);
    }

    private async Task Proxy(TcpListener listener, bool challenge, List<string> heads, CancellationToken stop)
    {
        var tunnels = new List<Task>();
        try
        {
            while (true)
            {
                TcpClient client = await listener.AcceptTcpClientAsync(stop);
                tunnels.Add(Tunnel(client));
            }
        }
        catch (OperationCanceledException)
        {
            // The test is over.
        }

        await Task.WhenAll(tunnels);

        async Task Tunnel(TcpClient client)
        {
            using (client)
            {
                try
                {
                    NetworkStream stream = client.GetStream();
                    var head = new StringBuilder();
                    var one = new byte[1];
                    while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && await stream.ReadAsync(one, stop) == 1)
                    {
                        head.Append((char)one[0]);
                    }

                    lock (heads)
                    {
                        heads.Add(head.ToString());
                    }

                    if (challenge)
                    {
                        await WireHub.Raw(stream, "HTTP/1.1 407 X\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n", stop);
                        return;
                    }

                    await WireHub.Raw(stream, "HTTP/1.1 200 Connection Established\r\n\r\n", stop);
                    using var upstream = new TcpClient();
                    await upstream.ConnectAsync(IPAddress.Loopback, hub.Port, stop);
                    await Task.WhenAny(stream.CopyToAsync(upstream.GetStream(), stop), upstream.GetStream().CopyToAsync(stream, stop));
                }
                catch (Exception exception) when (exception is IOException or OperationCanceledException or SocketException)
                {
                    // Either side closed the tunnel.
                }
            }
        }
    }

    private ConsumeOutcome Consume() =>
        new HttpConsumeClient(hub.Transport).Consume(Endpoint, command, claims, TestContext.Current.CancellationToken);

    private ConsumeOutcome ConsumeOrFailed(TimeSpan deadline) => Attempted(new HttpConsumeClient(hub.Transport, deadline));

    /// <summary>As the pipeline does: a thrown failure is an ambiguous outcome.</summary>
    private ConsumeOutcome Attempted(HttpConsumeClient client)
    {
        try
        {
            return client.Consume(Endpoint, command, claims, TestContext.Current.CancellationToken);
        }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException or IOException)
        {
            return ConsumeOutcome.Failed;
        }
    }
}
