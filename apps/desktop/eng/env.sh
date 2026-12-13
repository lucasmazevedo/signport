# SPDX-License-Identifier: GPL-3.0-or-later
# Source from bash or zsh with apps/desktop as the working directory: . eng/env.sh
# Keeps the SDK, the package folder and the CLI state inside the project.
_root="$PWD"
if command -v cygpath >/dev/null 2>&1; then _root="$(cygpath -m "$PWD")"; fi
export DOTNET_ROOT="$_root/.dotnet"
export PATH="$PWD/.dotnet:$PATH"
export DOTNET_MULTILEVEL_LOOKUP=0
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_HOME="$_root/.dotnet-home"
export NUGET_PACKAGES="$_root/.nuget/packages"
export NUGET_HTTP_CACHE_PATH="$_root/.nuget/http-cache"
export DOTNET_NUGET_SIGNATURE_VERIFICATION=true
unset _root
