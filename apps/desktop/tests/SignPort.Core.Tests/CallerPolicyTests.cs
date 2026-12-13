// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Core.Tests;

public sealed class CallerPolicyTests
{
    private const string Id = "abcdefghijklmnopabcdefghijklmnop";
    private const string Origin = $"chrome-extension://{Id}/";

    [Theory]
    [InlineData(true, Origin)]
    [InlineData(true, Origin, "--parent-window=0")]
    [InlineData(true, Origin, "--parent-window=1234567")]
    [InlineData(false)]
    [InlineData(false, "chrome-extension://ppppppppppppppppppppppppppppppp/")]
    [InlineData(false, $"chrome-extension://{Id}")]
    [InlineData(false, $"CHROME-EXTENSION://{Id}/")]
    [InlineData(false, Origin, "--parent-window=-1")]
    [InlineData(false, Origin, "--other")]
    [InlineData(false, "--parent-window=0", Origin)]
    [InlineData(false, Origin, "--parent-window=0", "extra")]
    public void Only_the_browser_launch_shape_from_a_listed_extension_is_allowed(bool allowed, params string[] arguments)
    {
        CallerPolicy policy = Load($$"""{"development":true,"allowedExtensionIds":["{{Id}}"]}""");

        Assert.Equal(allowed, policy.Allows(arguments));
    }

    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("""{"allowedExtensionIds":[]}""")]
    [InlineData("""{"allowedExtensionIds":["*"]}""")]
    [InlineData($$"""{"allowedExtensionIds":["{{Id}}","short"]}""")]
    [InlineData($$"""{"allowedExtensionIds":["{{Id}}"],"other":1}""")]
    [InlineData($$"""{"allowedExtensionIds":["{{Id}}"],"allowedExtensionIds":["{{Id}}"]}""")]
    public void Any_other_configuration_denies_everything(string configuration) =>
        Assert.False(Load(configuration).Allows([Origin]));

    [Fact]
    public void A_missing_or_oversized_file_denies_everything()
    {
        var log = new HostLog(Stream.Null);
        string missing = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "host.json");

        Assert.False(CallerPolicy.Load(missing, log).Allows([Origin]));
        Assert.False(Load($$"""{"allowedExtensionIds":["{{Id}}"]}""" + new string(' ', 20_000)).Allows([Origin]));
        Assert.False(CallerPolicy.DenyAll.Allows([Origin]));
    }

    [Fact]
    public void A_relative_configuration_path_denies_everything_even_when_the_file_exists()
    {
        string name = $"relative-{Guid.NewGuid():N}.json";
        File.WriteAllText(name, $$"""{"allowedExtensionIds":["{{Id}}"]}""");
        try
        {
            Assert.False(CallerPolicy.Load(name, new HostLog(Stream.Null)).Allows([Origin]));
            Assert.True(CallerPolicy.Load(Path.GetFullPath(name), new HostLog(Stream.Null)).Allows([Origin]));
        }
        finally
        {
            File.Delete(name);
        }
    }

    [Fact]
    public void A_browser_launch_is_recognized_even_when_not_allowed()
    {
        Assert.True(CallerPolicy.IsBrowserLaunch(["chrome-extension://unknown/"]));
        Assert.True(CallerPolicy.IsBrowserLaunch(["x", "--parent-window=0"]));
        Assert.False(CallerPolicy.IsBrowserLaunch([]));
        Assert.False(CallerPolicy.IsBrowserLaunch(["trust", "add"]));
    }

    private static CallerPolicy Load(string configuration)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, configuration);
            return CallerPolicy.Load(path, new HostLog(Stream.Null));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
