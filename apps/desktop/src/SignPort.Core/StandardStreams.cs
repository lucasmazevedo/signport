// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SignPort.Core;

/// <summary>
/// The streams of the browser pipe, taken away from the rest of the process. On Windows the standard
/// handles and the shared UCRT descriptors 0-2 are pointed at NUL and the host keeps private,
/// non-inheritable duplicates, so that later code (vendor middleware included) cannot write into the
/// frames by way of the process standard streams (plan P2 §4.4). This is not a sandbox: code in the
/// process can still find a handle deliberately.
/// </summary>
public sealed partial class StandardStreams
{
    private StandardStreams(Stream input, Stream output, Stream error) => (Input, Output, Error) = (input, output, error);

    public Stream Input { get; }

    public Stream Output { get; }

    public Stream Error { get; }

    /// <summary>Must run before anything else touches the console or loads a native module.</summary>
    public static StandardStreams Claim()
    {
        StandardStreams claimed = OperatingSystem.IsWindows()
            ? ClaimWindows()
            : new StandardStreams(Console.OpenStandardInput(), Console.OpenStandardOutput(), Console.OpenStandardError());
        Console.SetIn(TextReader.Null);
        Console.SetOut(TextWriter.Null);
        Console.SetError(TextWriter.Null);
        return claimed;
    }

    [SupportedOSPlatform("windows")]
    private static StandardStreams ClaimWindows()
    {
        SafeFileHandle input = Duplicate(StdInputHandle);
        SafeFileHandle output = Duplicate(StdOutputHandle);
        // A process without a usable standard error still serves; its diagnostics are then dropped.
        SafeFileHandle? error = TryDuplicate(StdErrorHandle);

        // The C runtime first: _dup2 closes the descriptor's previous handle and updates the Win32 one.
        RedirectDescriptor(0, read: true);
        RedirectDescriptor(1, read: false);
        RedirectDescriptor(2, read: false);
        RedirectHandle(StdInputHandle, GenericRead);
        RedirectHandle(StdOutputHandle, GenericWrite);
        RedirectHandle(StdErrorHandle, GenericWrite);

        return new StandardStreams(
            new FileStream(input, FileAccess.Read, bufferSize: 1),
            new FileStream(output, FileAccess.Write, bufferSize: 1),
            OpenDiagnostics(error));
    }

    [SupportedOSPlatform("windows")]
    private static Stream OpenDiagnostics(SafeFileHandle? handle)
    {
        if (handle is null)
        {
            return Stream.Null;
        }

        try
        {
            return new FileStream(handle, FileAccess.Write, bufferSize: 1);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            handle.Dispose();
            return Stream.Null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static SafeFileHandle Duplicate(int standardHandle) =>
        TryDuplicate(standardHandle) ?? throw new Win32Exception();

    [SupportedOSPlatform("windows")]
    private static SafeFileHandle? TryDuplicate(int standardHandle)
    {
        nint source = GetStdHandle(standardHandle);
        nint process = GetCurrentProcess();
        return source is not (0 or -1)
            && DuplicateHandle(process, source, process, out nint copy, 0, inherit: false, DuplicateSameAccess)
                ? new SafeFileHandle(copy, ownsHandle: true)
                : null;
    }

    [SupportedOSPlatform("windows")]
    private static void RedirectDescriptor(int descriptor, bool read)
    {
        const int ReadOnly = 0;
        const int WriteOnly = 1;
        int nul = Open("NUL", read ? ReadOnly : WriteOnly);
        if (nul < 0)
        {
            throw new IOException("The null device could not be opened.");
        }

        // nul equals the descriptor when the process had none open there; then nothing is left to do.
        if (nul != descriptor)
        {
            bool redirected = Dup2(nul, descriptor) == 0;
            _ = Close(nul);
            if (!redirected)
            {
                throw new IOException("A standard descriptor could not be redirected.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RedirectHandle(int standardHandle, uint access)
    {
        nint nul = CreateFile("NUL", access, ShareReadWrite, 0, OpenExisting, 0, 0);
        if (nul == -1 || !SetStdHandle(standardHandle, nul))
        {
            throw new Win32Exception();
        }
    }

    private const int StdInputHandle = -10;
    private const int StdOutputHandle = -11;
    private const int StdErrorHandle = -12;
    private const uint DuplicateSameAccess = 2;
    private const uint GenericRead = 0x8000_0000;
    private const uint GenericWrite = 0x4000_0000;
    private const uint ShareReadWrite = 3;
    private const uint OpenExisting = 3;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetStdHandle(int standardHandle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetStdHandle(int standardHandle, nint handle);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateHandle(
        nint sourceProcess, nint source, nint targetProcess, out nint target, uint access,
        [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateFile(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("ucrtbase.dll", EntryPoint = "_wopen", StringMarshalling = StringMarshalling.Utf16)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int Open(string name, int flags);

    [LibraryImport("ucrtbase.dll", EntryPoint = "_dup2")]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int Dup2(int source, int target);

    [LibraryImport("ucrtbase.dll", EntryPoint = "_close")]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int Close(int descriptor);
}
