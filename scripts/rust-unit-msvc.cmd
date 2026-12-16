@echo off
setlocal
rem Run from the repository root inside a VS developer environment.
rem BOOST_ROOT must contain the boost header directory.
rem Set VSCAN_TEST_SUITE=chimera to build the optional suite without PCRE.
if not defined BOOST_ROOT set "BOOST_ROOT=%CD%"
set "SRC=kingfisher-vectorscan-sys\vectorscan"
set "BITS=64"
set "ALLOC_ALIASES="
rem MSVC x86 prefixes C symbols with an underscore. Bind the two private
rem test hooks explicitly so that Rust also exports a valid x86 DLL.
if "%VSCMD_ARG_TGT_ARCH%"=="arm64" (
    set "ARCH=ARCH_AARCH64"
    set "TRIPLE=aarch64-pc-windows-msvc"
) else if "%VSCMD_ARG_TGT_ARCH%"=="x86" (
    set "ARCH=ARCH_IA32"
    set "TRIPLE=i686-pc-windows-msvc"
    set "BITS=32"
    set "ALLOC_ALIASES=/alternatename:?aligned_malloc_internal@ue2@@YAPAXII@Z=_vs_test_aligned_malloc /alternatename:?aligned_free_internal@ue2@@YAXPAX@Z=_vs_test_aligned_free"
) else (
    set "ARCH=ARCH_X86_64"
    set "TRIPLE=x86_64-pc-windows-msvc"
)
set "FEATURES=internal-tests"
set "OUTPUT=target\%TRIPLE%\public-test"
set "BINARY=unit-rust"
set TESTS="%SRC%\unit\hyperscan\*.cpp" "%SRC%\util\expressions.cpp" "%SRC%\util\ExpressionParser.cpp"
if /i "%VSCAN_TEST_SUITE%"=="chimera" (
    set "FEATURES=chimera"
    set "OUTPUT=target\%TRIPLE%\chimera-test"
    set "BINARY=unit-chimera-rust"
    set TESTS="%SRC%\unit\chimera\*.cpp"
    set "ALLOC_ALIASES="
)
if not exist "%OUTPUT%" mkdir "%OUTPUT%"
cargo build --release -p vectorscan-capi --features %FEATURES% --target %TRIPLE% || exit /b 1
rem The fixture only needs the platform flags and inline annotations from
rem the internal C header. MSVC does not accept GNU SIMD vector syntax.
(
echo #pragma once
echo #define ARCH_%BITS%_BIT
echo #define %ARCH%
echo #define RELEASE_BUILD
echo #define UE2COMMON_H
echo #define really_inline inline
echo #define UNUSED
echo #define DEBUG_PRINTF^(...^)
echo #include ^<ostream^>
echo namespace testing_internal { inline void DefaultPrintNonContainerTo^(std::nullptr_t, std::ostream *os^) { *os ^<^< "nullptr"; } }
echo #define MAX_OFFSET 0xffffffffffffffffULL
echo typedef unsigned long long u64a;
) > "%OUTPUT%\config.h"
(
echo #pragma once
echo #define HS_VERSION_STRING "5.4.13 Rust"
echo #define HS_VERSION_32BIT 84151552
echo #define HS_MAJOR 5
echo #define HS_MINOR 4
echo #define HS_PATCH 13
) > "%OUTPUT%\hs_version.h"
cl /nologo /std:c++17 /utf-8 /EHsc /MD /O2 /MP6 /DGTEST_LANG_CXX11=1 /DNDEBUG /DGTEST_HAS_PTHREAD=0 /DSRCDIR=kingfisher-vectorscan-sys/vectorscan /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /FIconfig.h /I"%OUTPUT%" /I"%SRC%\src" /I"%SRC%" /I"%SRC%\unit" /I"%BOOST_ROOT%" /Fo"%OUTPUT%\\" /Fe"%OUTPUT%\%BINARY%.exe" "%SRC%\unit\gtest\gtest-all.cc" %TESTS% "target\%TRIPLE%\release\vectorscan_capi.lib" /link %ALLOC_ALIASES% legacy_stdio_definitions.lib kernel32.lib ntdll.lib userenv.lib ws2_32.lib dbghelp.lib synchronization.lib advapi32.lib bcrypt.lib || exit /b 1
"%OUTPUT%\%BINARY%.exe" --gtest_output=xml:%OUTPUT%\rust.xml %*
