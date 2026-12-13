/* SPDX-License-Identifier: GPL-3.0-or-later
 * Test library of the D1 native output gate: writes to standard output and error through every path a
 * middleware would use. Built by the CI with MSVC, once with /MD (shared UCRT) and once with /MT
 * (statically linked CRT). No binary is committed.
 */
#include <io.h>
#include <stdio.h>
#include <windows.h>

__declspec(dllexport) void __cdecl signport_noise(void)
{
    static const char text[] = "SIGNPORT-NATIVE-NOISE";
    DWORD written;

    printf("%s-printf", text);
    fflush(stdout);
    fputs(text, stderr);
    fflush(stderr);
    _write(1, text, (unsigned)sizeof text - 1);
    _write(2, text, (unsigned)sizeof text - 1);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, (DWORD)sizeof text - 1, &written, NULL);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), text, (DWORD)sizeof text - 1, &written, NULL);
}
