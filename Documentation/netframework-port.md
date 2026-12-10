# Porting Fido2.Models and Fido2 to .NET Framework 4.7.2

> **Status: implemented, not committed (2026-12-08).** Stages 0–4 are done. Decisions D1–D13 (section 4) were
> approved before Stage 1 and are implemented as proposed; section 5.4 lists where the implementation differs in
> detail from the plan. Results are in section 13. Nothing has been committed, pushed, tagged or published: the
> packages exist only in the git-ignored `./artifacts` directory.

## 1. Goal and ground rules

- Make `Src/Fido2.Models` and `Src/Fido2` usable in-process from an ASP.NET MVC 5 application on
  .NET Framework 4.7.2, without external services.
- The port is **additive**: a new target framework is added next to `net8.0` and `net10.0`. Their code
  paths, package graph and test results stay as they are.
- Old-target differences live in narrow `#if` blocks and in one internal polyfill directory, so that later
  merges from upstream stay cheap.
- No security check is weakened to make something compile. Where the old target cannot verify something as
  strictly as net8, it refuses (exception or verification failure), and the case is listed in section 10.
- No hand-written cryptography. ECDSA and RSA stay on the platform (CNG). Ed25519, which .NET Framework does
  not have, uses BouncyCastle.Cryptography 2.7.0 on the old target only; net8/net10 keep NSec. Where BouncyCastle
  already implements a format the old target lacks (PEM, the two ECDSA signature encodings), it is used instead of
  ported code (section 17).
- `Src/Fido2/build/fido2.targets` (the error for net461/net462) stays unchanged.

## 2. Starting point (2026-12-08)

- HEAD `c424274`, working tree clean: `git status --short` was empty before any work. The task description
  mentioned uncommitted changes (for example in `BlazorWasmDemo/Server`); there were none.
- SDKs installed: 10.0.303, 10.0.404 and 11.0.100 (the default; there is no `global.json`). The .NET Framework
  4.7.2/4.8 targeting packs and the 4.8.1 runtime are installed.
- **Build environment.** On this machine the user-level NuGet configuration adds two private feeds. With
  central package management and `TreatWarningsAsErrors`, NuGet turns NU1507 ("several package sources") into
  an error in all 14 projects before anything compiles. Every build in this work restores with a copy of the
  repository's `nuget.config` with `<clear />` added to `packageSources`, which is what CI sees. The
  repository's `nuget.config` is not changed.
- **Baseline**, Release configuration, SDK 11.0.100:

| Test project | net8.0 | net10.0 |
|---|---|---|
| Fido2.Tests | 1104 passed, 1 failed, 0 skipped (1105) | 1113 passed, 1 failed, 0 skipped (1114) |
| Fido2.Models.Tests | 17 passed (17) | 17 passed (17) |
| Fido2.Ctap2.Tests | 102 passed (102) | 102 passed (102) |
| Fido2.AspNet.Tests | 19 passed (19) | 19 passed (19) |
| Fido2.BlazorWebAssembly.Tests | 8 passed (8) | 8 passed (8) |

  The one failure is the same test on both targets: `Fido2Tests.TestAppleAppAttestProd`. It compares the
  operating system's certificate-chain status text with English strings, and this machine's Windows display
  language is Polish ("Wymagany certyfikat jest poza okresem ważności…"). It is environment-dependent and
  pre-existing.

## 3. Method

1. **Trial compile.** The real sources of Models, Fido2, Fido2.Development (and Fido2.Ctap2, for information),
   Fido2.Models.Tests and Fido2.Tests were compiled for `netstandard2.0` and `net472` from scratch copies
   outside the repository, round by round, with throwaway patches that were never applied to the repository.
   Appendix A (library) and Appendix B (tests) list every missing API with its locations.
2. **Seven read-only deep dives**, each with small experiments on this machine (.NET Framework 4.8.1 runtime,
   Windows 11, x64 and x86): certificate chains, ECDSA/RSA, Ed25519, BCL gaps, language features and JSON,
   MDS/HTTP, and tests. Their results are the evidence behind the decisions below.
3. **Implementation in four stages**, each closed by a full Release build of the solution and a full test run.
   In addition:
   - the net8.0/net10.0 assemblies were compared, IL and metadata, with a build of the unchanged HEAD sources;
   - a net472 console application consumed the packed packages from an isolated package cache (section 12);
   - Fido2 was built with `DisableNSec=true` for all three targets (section 8.4).

## 4. Decisions (approved)

| # | Topic | Decision | Implemented |
|---|---|---|---|
| **D1** | Target frameworks | Fido2.Models: add `netstandard2.0`. Fido2 and Fido2.Development: add `net472`, **instead of** netstandard2.0. Fido2.Models.Tests and Fido2.Tests: add `net472`, on Windows only. | As proposed |
| **D2** | C# version on the old targets | C# **14** on the old targets only, so that missing static members can be filled with extension members and call sites stay unchanged. net8/net10 stay on C# 13. | As proposed |
| **D3** | Compiler attribute polyfills | PolySharp 1.17.1, `PrivateAssets=all`, referenced for the old targets only, with an explicit allow-list of generated types. | As proposed (12 types) |
| **D4** | Certificate chains (`CustomTrustStore`, `DisableCertificateDownloads`) | A Windows-only crypt32 chain engine: exclusive root store, all certificate downloads disabled, plus explicit checks of the status bits and of the anchor's `RawData`. No managed `ExtraStore` + `AllowUnknownCertificateAuthority` fallback. | As proposed, as a drop-in type (5.4) |
| **D5** | Public API using `IReadOnlySet<string>` | `ISet<string>` on the old targets. | As proposed |
| **D6** | Ed25519 | BouncyCastle `Rfc8032.Ed25519` with full validation of both the public key and R. It is stricter than libsodium for keys with a small-order component. | As proposed |
| **D7** | ECDSA DER signature parsing | BouncyCastle's strict DER decoding (`StandardDsaEncoding`) and IEEE P1363 encoding (`PlainDsaEncoding`). Until 2026-12-09: a converter that reproduced net8's conversion exactly, including its one leniency, which BouncyCastle rejects (7 of 436 vectors). | Revised 2026-12-09 (8.2, 17); call sites unchanged (5.4) |
| **D8** | Certificates loaded from attestation data and MDS | Accept only X.509 certificate content on the old target, as net10 does (net8 also accepts PFX). | As proposed |
| **D9** | Tests that use `Fido2.AspNet` types | Link the `Fido2.AspNet` source files that do not depend on ASP.NET Core into the net472 test build (test-only). | As proposed |
| **D10** | `ConfigureAwait` in library code | No change. Document "async all the way" for MVC 5 hosts. | As proposed |
| **D11** | Package versions on the old targets | New old-target-only packages at 10.0.15 (the supported LTS line). Pins shared with net8/net10 stay unchanged. | As proposed |
| **D12** | x5u (PEM) certificate chains in MDS | BouncyCastle's `PemReader`; CERTIFICATE blocks only, X.509 content only, and a malformed PEM block refuses the whole chain. Until 2026-12-09: a port of `PemEncoding.TryFind` from dotnet/runtime (MIT). | Revised 2026-12-09 (8.8, 17) |
| **D13** | Fido2.Ctap2 | Not ported. | As proposed |

## 5. What was implemented

### 5.1 Project files

- **Fido2.Models:** `$(TargetFrameworks);netstandard2.0`, the import of `Src/Polyfills/Polyfills.props`, and four
  packages for netstandard2.0 only (section 9.2).
- **Fido2:** `$(TargetFrameworks);net472`, the import, `Src/Polyfills/Fido2/**` compiled for net472, the NSec
  reference removed for net472, four packages for net472, and BouncyCastle.Cryptography for net472 (also with
  `DisableNSec=true` since 2026-12-09, section 8.4). A net472-only `NoWarn` (section 7.3).
- **Fido2.Development:** `$(TargetFrameworks);net472`, the import, and `AssemblyInfo.cs` removed from the net472
  compilation, because `[assembly: ExcludeFromCodeCoverage]` is not valid on assemblies before .NET 5. The source
  file is not edited.
- **Fido2.Models.Tests and Fido2.Tests:** `net472` when `'$(OS)' == 'Windows_NT'`; Fido2.Tests' other net472
  conditions are in section 11.
- **Directory.Packages.props:** one new `ItemGroup` with 14 `PackageVersion` entries (section 9.2). No existing
  entry changed.
- **`Src/Polyfills/Polyfills.props`** (new): the shared settings for the old targets — `LangVersion` 14,
  `IsTrimmable` false, the PolySharp allow-list, `Common/**` compiled in, and the PolySharp reference.

Every new property, item and import is either additive (`$(TargetFrameworks);…`) or conditioned on the old
target, so net8.0 and net10.0 evaluate as before. The IL comparison in section 13 confirms it.

### 5.2 `Src/Polyfills` (internal types, old targets only)

All files are guarded by `#if !NET`; CNG-specific code is additionally guarded by `NETFRAMEWORK`.

| File | Contents |
|---|---|
| `Common/CryptographyPolyfills.cs` | `SHA1/256/384/512.HashData` (array, span, span→span) and `HashSizeInBits/HashSizeInBytes` as C# 14 static extension members over `IncrementalHash`; `RandomNumberGenerator.GetBytes(int)` and `Fill` over `RandomNumberGenerator.Create()` |
| `Common/SystemPolyfills.cs` | `ArgumentNullException.ThrowIfNull`, `ArgumentException.ThrowIfNullOrWhiteSpace`, `Convert.ToHexString/FromHexString`, `Enum.IsDefined<T>`, `DateTimeOffset.UnixEpoch`, `Random.Shared`, `OperatingSystem.IsMacOS`, `string.Concat(span, span)`; instance helpers `Guid.TryWriteBytes`, `AsSpan(Range)`, span `Trim/TrimStart`, `EnumerateLines` |
| `Common/Base64Polyfills.cs` | `Base64.IsValid` with the .NET 8 rules, and the whitespace-skipping decoder for the relaxed Base64 path (9.1) |
| `Common/CollectionPolyfills.cs` | `KeyValuePair` deconstruction, `IDictionary.TryAdd` |
| `Common/ArrayBufferWriter.cs` | Port of `System.Buffers.ArrayBufferWriter<T>` (dotnet/runtime, MIT) |
| `Common/X509Polyfills.cs` | `FirstOrDefault` over `X509ExtensionCollection`, `X509Certificate2.RawDataMemory`, and `LoadCertificate` (X.509 content only, D8) |
| `Common/TaskPolyfills.cs` | `Task<T>.WaitAsync(CancellationToken)` |
| `Common/MediaTypeNamesPolyfills.cs` | `MediaTypeNames.Application.Json` |
| `Common/GuidPolyfills.cs` | `GuidPolyfills.CreateBigEndian`, behind the four `new Guid(span, bigEndian: true)` sites |
| `Fido2/LegacyX509Chain.cs` | The chain engine of D4 (section 8.6) |
| `Fido2/X509ChainTrustMode.cs` | The .NET 5 enum (`System`, `CustomRootTrust`), so the `TrustMode` lines compile unchanged |
| `Fido2/SignaturePolyfills.cs` | The .NET 5 `DSASignatureFormat` enum, the `ECDsa`/`RSA` `VerifyData` overloads, and the DER→P1363 conversion over BouncyCastle's DSA encodings (D7) |
| `Fido2/CngKeyPolyfills.cs` | `RSACng`/`ECDsaCng` creation from parameters, and `EcCurvePolyfills.WithOidValue` (8.2) |
| `Fido2/Ed25519PublicKey.cs` | Ed25519 over BouncyCastle (D6); compiled out with `DisableNSec=true` |
| `Fido2/HttpPolyfills.cs` | `HttpClient`/`HttpContent` overloads with `CancellationToken`, and the synchronous `Send`/`ReadAsStream` used by the CRL download |
| `Fido2/PemCertificatePolyfills.cs` | `X509Certificate2Collection.ImportFromPem` over BouncyCastle's `PemReader` (D12) |

### 5.3 Edits to existing sources

21 library source files have narrow edits (Appendix C): 3 in Models and 18 in Fido2. The pattern is always
`#if NET` with the original line untouched, then `#else` with the old-target line. Two sites instead add one line
under `#if !NET` (the curve OID repair in `EcCurveExtensions.cs` and `FidoU2f.cs`). Every edit carries a short
comment with its reason.

### 5.4 Where the implementation differs from the plan

Each of these was checked for security impact; none relaxes a check.

1. **ECDSA and RSA signature sites (D7) are unchanged.** The plan put an `#if` at the four DER signature sites
   and at the RSA span site. Instead, `SignaturePolyfills.cs` supplies the .NET 5 `DSASignatureFormat` enum and
   the missing `VerifyData` overloads as extension methods, so those five lines compile as they are. A real
   instance method always wins over an extension method, so this cannot affect net8/net10. Verification stays
   on `ECDsaCng`/`RSACng`; only the DER→P1363 re-encoding happens before it (with BouncyCastle since 2026-12-09),
   covered by 436 ECDSA and 89 RSA vectors with net8 results (section 11).
2. **Chain sites (D4) differ only in the type they create.** `LegacyX509Chain` exposes the members the six sites
   use: `ChainPolicy` (`TrustMode`, `CustomTrustStore`, `ExtraStore`, `RevocationMode`, `VerificationFlags`,
   `VerificationTime`, `DisableCertificateDownloads`), `ChainElements`, `ChainStatus`, and an implicit conversion
   to `X509Chain`. Every policy line, the anchor loop, the pin checks and the CRL code are shared with net8.
3. **No CRLF branch in `AppleAppAttest`.** `LegacyX509Chain.ChainStatus` already removes the trailing line break
   that .NET Framework adds to each status text.
4. **HTTP call sites are unchanged.** Extension methods with `CancellationToken` in `HttpPolyfills.cs` replace the
   planned `#if`s. Responses are read with `ResponseContentRead`, so cancellation still covers the whole
   download; `ReadAsStringAsync(ct)` then only reads buffered content.
5. **The MDS 429 message.** No helper was added: on the old target the error text reads "server returned 429 429"
   instead of "429 TooManyRequests". The retry decision is the same.
6. **`RSA.Create()` in the test process** maps to `RSACng` itself rather than to a test subclass, because `RSACng`
   is sealed on .NET Framework. The check that the library does not depend on that mapping is a dedicated test
   that maps `RSA.Create()` back to `RSACryptoServiceProvider` while it verifies a PS256 signature through the
   library (section 11).
7. **AIA and hang traps.** The five existing AIA-trap tests (`CryptoUtilsTests`, `Attestation/Apple.cs`,
   `AppAttestTests` and two in `Mds/Fido2MetadataServiceRepositoryTests`) now run on net472 through the library's
   own chain sites and assert that no request is made. They were not duplicated. The hang case reduces to the
   same assertion: without a request, nothing can block.

## 6. Target frameworks (D1)

### Fido2.Models: `netstandard2.0`

This follows the preference in the task. Models contains data types, JSON converters and one SHA-1 identifier
hash; nothing in it needs an API that `net472` has and `netstandard2.0` lacks, apart from `HashSet<T>(int)` (two
lines).

In Stage 0, a net472 *application* consuming a netstandard2.0 build of the library reported MSB3277 (System.Memory
version conflict) and got no binding redirect. Stage 1 checked this with the real package: a net472 console
application consuming Fido2.Models from a local package built clean, got its binding redirects generated, and
ran on .NET Framework. The fallback (adding `net472` next to `netstandard2.0`) was not needed.

### Fido2 and Fido2.Development: `net472` instead of `netstandard2.0`

- **RSA.** On .NET Framework, `RSA.Create()` returns `RSACryptoServiceProvider`. It cannot verify PSS (PS256,
  PS384, PS512), and it imports keys differently: 42 of 89 RSA test vectors gave a different result than net8.
  `RSACng` gives the same result as net8 on 98 of 98 vectors, but it is only in the net472 reference set. With
  netstandard2.0 it could only be reached through a run-time `CryptoConfig` lookup, or through a new
  cryptography package that is not approved.
- **Certificate chains.** The replacement for `CustomTrustStore` and `DisableCertificateDownloads` (D4) calls
  crypt32, so it works only on Windows. A netstandard2.0 asset would also be loaded by .NET Core 2.x–7, Mono,
  Xamarin and Unity on any operating system, where the library would have to refuse these features on runtimes
  that cannot be tested here. A net472 asset is loaded only by .NET Framework 4.7.2+ applications, which is
  exactly what the net472 tests exercise.
- **Smaller gaps.** `Enumerable.ToHashSet`, `HashSet<T>(int)`, `RSA.Create(RSAParameters)` and `RSA.Create(int)`
  exist in net472 and are missing in netstandard2.0.
- **One asset, one test leg.** With netstandard2.0 *and* net472, the net472 test project would load only the
  net472 asset, so the netstandard2.0 asset would need a second test leg.

### Tests: `net472`, Windows only

Fido2.Models.Tests and Fido2.Tests get `net472` only when `'$(OS)' == 'Windows_NT'`. CI runs the same tests on
Ubuntu and macOS, where no .NET Framework test host exists; the Windows CI job will also run the net472 leg.
Building the net472 library on Linux should work through the Microsoft.NETFramework.ReferenceAssemblies package
that the SDK adds automatically; this was not tried here (section 15).

### Not ported

- **Fido2.Ctap2 (D13).** It needs AES-GCM, raw ECDH secret agreement and HKDF, which .NET Framework does not
  have. That would mean new BouncyCastle cryptography, and nothing in Fido2.Tests needs Ctap2.
- **Out of scope as requested:** Fido2.AspNet, Fido2.BlazorWebAssembly, Demo, BlazorWasmDemo and conformance.
  They build as before.

## 7. Polyfill strategy (D2, D3)

### 7.1 Compiler attributes: PolySharp

`init`, `required`, records, the nullable-flow attributes and `DynamicallyAccessedMembers` need attribute types
that .NET Framework lacks. Some of them exist only as *internal* copies in System.Text.Json and
Microsoft.Bcl.Memory.

PolySharp 1.17.1 generates them at build time, referenced only for the old targets with `PrivateAssets=all`:

- It ships nothing: the packages declare no PolySharp dependency, and the net8/net10 assemblies contain no
  polyfill types.
- An explicit `PolySharpIncludeGeneratedTypes` allow-list of 12 types; if a type is missing, the old-target build
  fails at compile time.
- It works with the `InternalsVisibleTo` test project. Hand-written internal attribute files caused CS0436 errors
  in the same setup, which `TreatWarningsAsErrors` turns into build failures.

The library uses no C# feature that needs run-time support .NET Framework lacks: no default interface members,
static abstract members, generic attributes outside the existing `#if NET9_0_OR_GREATER` blocks, inline arrays or
ref fields (source scan and trial compile).

### 7.2 Missing BCL APIs

In order of preference:

1. **C# 14 static extension members (D2)** for missing static members, for example
   `extension(SHA256) { public static byte[] HashData(byte[] source) … }`. About 65 library call sites and about
   350 test sites compile unchanged.
   - A real member always wins over an extension member, so on net8/net10 nothing could change even if a
     polyfill were visible.
   - Exception types keep their identity, and nothing is shadowed.
   - `LangVersion 14` applies to the old targets only. The repository already needs the .NET 10 SDK, which brings
     that compiler.
2. **Classic extension methods** for missing instance members and overloads (table in 5.2).
3. **Internal ports of missing types** (MIT, from dotnet/runtime): `ArrayBufferWriter<T>` and the PEM finder.
4. **Narrow `#if` blocks** where no polyfill can work: constructors (`Guid(span, bigEndian)` ×4,
   `BigInteger(span, …)`, `X500DistinguishedName(span)`, the certificate loader), constant contexts
   (`AuthenticatorData.cs:22`, the `ushort` initializers in `Tpm.cs`), `await using` on `FileStream` ×2,
   `HttpStatusCode.TooManyRequests` in a pattern, `HashSet<T>(int)`, the `IReadOnlySet<string>` surface (D5), and
   the security-relevant type choices (chain engine, CNG key types, Ed25519).

Rejected options:

- **A source-declared `System.Runtime.CompilerServices.RuntimeHelpers`** to supply `GetSubArray` for
  `array[a..b]`. An IL diff showed it silently changes code generation elsewhere (record `PrintMembers`, array
  initializers). The single library site uses an `#if` instead.
- **Same-named shadow types in namespace `Fido2NetLib`**, for example an internal `SHA256` class. They break
  `Enum` constraints, exception types and `catch` clauses, and cause CS0104 ambiguities in the test build.

Measured side effects of C# 14 on the old targets: a few `array.SequenceEqual(…)` calls bind to
`MemoryExtensions.SequenceEqual` (same result for the non-null operands used), and `string` to
`ReadOnlySpan<char>` lowers to `AsSpan` (which maps `null` to an empty span). In the tests, `array.Reverse()` would
bind to the in-place span overload; a test-only `Reverse<T>(this T[])` restores the binding, as .NET 10 does.

### 7.3 Warnings on the old targets

The net472 build of Fido2 shows three nullable warnings, caused by the .NET Framework reference assemblies having
no nullability annotations, and XML-doc `cref`s to net8-only APIs (CS1574). Fido2.csproj therefore has
`<NoWarn>$(NoWarn);CS8602;CS8604;CS8767;CS1574</NoWarn>` for net472 only, with a comment. The same sources are
still fully nullable-checked and doc-checked by the net8 and net10 builds. Fido2.Models and Fido2.Development need
no `NoWarn`. `TreatWarningsAsErrors` and `Nullable` stay on everywhere.

## 8. Cryptography and certificates (D4, D6, D7, D8, D12)

### 8.1 Hashing and random numbers

- The `SHA*.HashData` polyfills use `IncrementalHash`, which wraps the CAPI `SHA*CryptoServiceProvider` on .NET
  Framework. `SHA256.Create()` is not used: on .NET Framework it returns `SHA256Managed`, which throws under a FIPS
  policy for applications targeting 4.7.2 (documented .NET Framework behaviour, not tested here; FIPS mode is off
  on this machine).
- Signatures are verified with `VerifyData`, so CNG hashes internally, as on net8.
- Challenges come from `RandomNumberGenerator.Create()`, which is `RNGCryptoServiceProvider` (a CSPRNG) on .NET
  Framework. `System.Random` is never used for anything security-relevant.

### 8.2 ECDSA

- **Keys** are created with `new ECDsaCng()` + `ImportParameters` (`CngKeyPolyfills.CreateECDsa`). CNG validates
  that the point lies on the curve, as on net8: off-curve and malformed points give the same exceptions as net8 in
  the vectors.
- **Signatures.** The four DER signature sites (`CredentialPublicKey.cs`, `FidoU2f.cs`, `AndroidKey.cs`,
  `CertificateRevocationList.cs`) call the `VerifyData(…, DSASignatureFormat.Rfc3279DerSequence)` extension, which
  converts DER to IEEE P1363 and calls `ECDsaCng.VerifyData(byte[], byte[], HashAlgorithmName)`. Since 2026-12-09
  the conversion (`EcdsaDerSignature`) is BouncyCastle's:
  1. Look up the order n of the key's named curve: `ExportParameters`, the OID repaired as described below, then
     `ECNamedCurveTable`. An unnamed or unknown curve does not verify.
  2. Refuse input longer than `StandardDsaEncoding.GetMaxEncodingSize(n)` before parsing. BouncyCastle's ASN.1
     parser recurses into nested structures, so without this limit a client could send a signature of nested
     SEQUENCEs deep enough to exhaust the stack, an uncatchable `StackOverflowException` that ends the IIS worker
     process. With it, at most 139 bytes (P-521) reach the parser.
  3. `StandardDsaEncoding.Decode(n, ...)`: one SEQUENCE of exactly two INTEGERs with nothing after it, each
     non-negative and below n, and the input must equal the canonical DER encoding of the two values, so
     non-minimal lengths and integers are refused whatever BouncyCastle's `AllowUnsafeInteger` setting is.
  4. `PlainDsaEncoding.Encode(n, r, s)`: each value right-aligned into the byte length of n (32/48/66/32 bytes for
     P-256/384/521 and secp256k1, the field sizes .NET uses).
  5. Any malformed input returns `false`, never an exception.
- **D7, revised.** net8 accepts one non-canonical form: an INTEGER with the top bit set and no 0x00 pad (a negative
  number in DER) when it is no longer than the field size. Until 2026-12-09 the port mirrored that; BouncyCastle
  rejects it. This is encoding malleability, not a forgery, so the change is stricter, never laxer: it diverges on
  7 of the 436 vectors (`true` on net8, `false` here), and the test asserts exactly those 7. None of the
  authenticator data in the test suite uses this form (every attestation and assertion test passes). Values at or
  above n, which net8 leaves to CNG, are now refused before CNG; the outcome is the same.
- **The missing curve OID.** On .NET Framework, `ExportParameters().Curve.Oid.Value` is `null` for every named
  curve; only `FriendlyName` is set (`nistP256`, `nistP384`, `nistP521`, `secP256k1`). Without a fix,
  `EcCurveExtensions.ToCoseCurve` and the P-256 check in `FidoU2f.cs` would throw `NullReferenceException` for
  every EC certificate. `EcCurvePolyfills.WithOidValue` restores the OID value from the friendly name before
  these checks; the checks themselves are unchanged.
- secp256k1 works on CNG on Windows 10 / Server 2016 and later. BouncyCastle never verifies an ECDSA signature: it
  only re-encodes it and supplies the curve order.

### 8.3 RSA

Keys are created with `new RSACng()` + `ImportParameters` (`CngKeyPolyfills.CreateRsa`), so the result does not
depend on `RSA.Create()` or on `machine.config` CryptoConfig mappings. Results matched net8 on 98 of 98 vectors in
Stage 0, and on the 89 stored vectors in the net472 tests: PSS with salt lengths different from the hash length,
keys too small for the padding, and modulus/exponent edge cases. Keys taken from certificates
(`GetRSAPublicKey`) are already `RSACng`.

### 8.4 Ed25519 (D6)

On net8/net10, NSec (libsodium) verifies EdDSA (COSE -8 and -19); NSec 25.4.0 has only a net8.0 asset.

- **Plain BouncyCastle is weaker than libsodium.** `Ed25519Signer` and the static `Ed25519.Verify` accepted 60 of
  176 crafted edge-case signatures that libsodium rejects (small-order and mixed-order R, cofactored-only
  signatures). None is a forgery, but accepting them would be a weakening.
- **Old-target implementation** (`Ed25519PublicKey`, over `Org.BouncyCastle.Math.EC.Rfc8032.Ed25519`):
  - Import: check the length (the same `FormatException` as NSec), then `ValidatePublicKeyFullExport`. A key that
    fails validation imports, as with NSec, but never verifies.
  - Verify: require a 64-byte signature, run `ValidatePublicKeyFull` on R, then `Verify(…, PublicPoint, …)`.
  - It never accepts a vector that libsodium rejects. It rejects 18 vectors that libsodium accepts; all 18 use
    public keys with a small-order (torsion) component, which honest key generation never produces.
  - On 1000 random signatures, 1000 tampered copies, the RFC 8032 vectors and the WebAuthn L3 Ed25519 assertion,
    its verdicts were identical to NSec's. Cost on .NET Framework: about 79 µs per key import and 184 µs per
    verification.
- **Build structure.** `CredentialPublicKey.cs`: `FIDO2_DISABLE_NSEC` refuses as before; `#if NET` runs the
  unchanged NSec code; otherwise `Ed25519PublicKey`. The crv check, the Ed448 refusal and the error mapping stay in
  the shared code. Ed448 stays `UnimplementedAlgorithm`.
- **`DisableNSec=true`** was built for net8.0, net10.0 and net472 in a scratch copy of the sources: 0 warnings; no
  NSec in the package graph of any target; a smoke test got `UnimplementedAlgorithm` for an EdDSA key on .NET
  Framework and on .NET 8, while EC keys worked. Since 2026-12-09 the net472 build references BouncyCastle with
  `DisableNSec=true` too, for PEM and the ECDSA signature encoding (section 17); `Ed25519PublicKey` is still compiled
  out and EdDSA is still refused. Checked again on 2026-12-09: BouncyCastle only in the net472 package graph, no
  `Ed25519PublicKey` in the net472 assembly, and the `DisableNSec` refusal in `CredentialPublicKey`; net8.0 and
  net10.0 have neither NSec nor BouncyCastle. `building-without-nsec.md` has a short note about the old target.

### 8.5 ML-DSA

It stays under `#if NET10_0_OR_GREATER`. The old target refuses it with `UnimplementedAlgorithm`, as net8 already
does; the existing test `ReportsMLDsaAsUnimplementedOnPlatformsWithoutIt` covers it on net472 too.

### 8.6 Certificate chains (D4) — the most security-sensitive part

The library builds chains in six places. All use `RevocationMode.NoCheck` (revocation is checked by library code)
and `DisableCertificateDownloads = true`.

| Mode | Sites | net8 rule |
|---|---|---|
| Strict custom root | `Apple.cs`, `AndroidSafetyNet.cs`, `AppleAppAttest.cs` | `CustomRootTrust` with the one configured root; `Build()` decides |
| Anchor anywhere | `CryptoUtils.ValidateTrustChain` | `CustomRootTrust` over all metadata anchors + `AllowUnknownCertificateAuthority`; trusted only if a declared anchor (compared by `RawData`) sits above the attestation certificate |
| System trust + pin | `Fido2MetadataServiceRepository.cs`, `ConformanceMetadataRepository.cs` | Windows trust plus a pinned root |

`TrustMode`, `CustomTrustStore` and `DisableCertificateDownloads` do not exist on .NET Framework. Measured on .NET
Framework 4.8.1 in Stage 0:

- **The managed `X509Chain` always downloads** the issuer named in a certificate's AIA extension when the issuer
  is missing, with the default policy, with `ExtraStore` + `AllowUnknownCertificateAuthority`, and with
  `UrlRetrievalTimeout = 1 ms`. An attacker who sends an attestation therefore makes the server request any URL
  they choose (SSRF); against a server that never answers, `Build` blocked for 15 seconds, and the downloaded
  certificate was used for path building and persisted in the user's URL cache.
- **`AllowUnknownCertificateAuthority` hides both `UntrustedRoot` and `PartialChain`.** `Build()` returned `true`
  for a foreign root, a self-signed leaf, a partial chain, an attacker-served root, and a chain to a
  Windows-trusted root that was not supplied: 10 of the 13 scenarios net8 rejects at the strict sites. An explicit
  `RawData` root check restores the decisions only if it also reads the chain-level status, and it cannot stop the
  downloads.

**Implementation: `LegacyX509Chain`** (`Src/Polyfills/Fido2/LegacyX509Chain.cs`, Windows only). It does what .NET
itself does on Windows, for exactly the policies the library uses:

- **Policy check first, fail closed.** `Build` throws `NotSupportedException` unless `RevocationMode` is `NoCheck`,
  `DisableCertificateDownloads` is set, and the verification flags are at most `AllowUnknownCertificateAuthority`.
  It throws `PlatformNotSupportedException` when not running on Windows (this also covers Mono running the net472
  asset). It needs full trust.
- **Engine.** `CertCreateCertificateChainEngine` with `hExclusiveRoot` set to a memory store of the configured
  anchors for `CustomRootTrust`; the default engine for `System`. A real store is always passed, even when empty:
  passing NULL silently gives an engine that trusts the Windows root store. `CERT_CHAIN_EXCLUSIVE_ENABLE_CA_FLAG` is
  never set, because .NET does not set it.
- **Chain.** `CertGetCertificateChain` with `CERT_CHAIN_DISABLE_AIA | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE`, plus
  `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL` as a second safety net, at the configured verification time.
- **Verdict** = all of:
  - `CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE)` with the requested flags accepts the chain;
  - the raw chain error bits contain nothing the requested flags do not tolerate (nothing at all, or only
    `UNTRUSTED_ROOT | PARTIAL_CHAIN` with `AllowUnknownCertificateAuthority`);
  - with `CustomRootTrust` and without `AllowUnknownCertificateAuthority`, the last chain element's `RawData`
    equals one of the configured anchors.
- **Shared code.** The chain is exposed as a real `X509Chain` (`new X509Chain(IntPtr)`), so the anchor loop in
  `ValidateTrustChain`, the pin checks and the CRL code run unchanged. `ChainStatus` texts have the trailing line
  break that .NET Framework adds removed, as on .NET 5+.
- **Interop.** `DllImport` with `DefaultDllImportSearchPaths(System32)`, `SafeHandle`s for the store, engine and
  chain context, and structure layouts from dotnet/runtime.

Evidence:

- Stage 0: identical to net8 `CustomRootTrust` + `DisableCertificateDownloads` in 21 of 21 scenarios (result,
  status flags, chain elements, first status text), in 7 of 7 MDS-style System-trust scenarios, and on the real App
  Attest chains; the same in a 32-bit process; zero network requests, also when the AIA URL hung or served an
  issuer.
- net472 tests (section 11): foreign root, self-signed leaf, a chain whose root is only in the Windows root store
  (with an embedded public Microsoft certificate; no store is modified), partial chain, expired leaf, look-alike
  intermediate, intermediate anchor with and without its root, empty anchor list, unsupported policies; plus the
  five existing AIA-trap tests through the library's sites, and every attestation and MDS test.

On how this relates to the task description: the task suggested `ExtraStore` + `AllowUnknownCertificateAuthority`
with an explicit `RawData` root check. The explicit `RawData` and status checks are kept as defence in depth; the
managed engine is not used, because it cannot be stopped from downloading.

Residual differences:

- Parity is with net8 **on Windows**.
- Stricter than net8, never laxer: the cache-only flag, and the raw-status check, which refuses a chain whose raw
  status has an error bit that the BASE policy alone would let through (for example a weak-signature bit raised by
  a local weak-crypto policy). Both were outcome-neutral in every tested scenario.
- `CERT_CHAIN_DISABLE_AIA` was verified on Windows 11 only; Windows 7 SP1, 8.1 and Server 2012 R2 are unverified,
  which is why the cache-only flag is added.

### 8.7 Loading certificates from untrusted bytes (D8)

On net8, `X509CertificateHelper.CreateFromRawData` uses the span constructor, which also accepts PFX/PKCS#12, and
on .NET Framework loading a PFX persists its private key in the user profile. net10 uses `X509CertificateLoader`,
which accepts only certificates. The old target requires `X509Certificate2.GetCertContentType(bytes) == Cert`
before `new X509Certificate2(byte[])` (`X509Polyfills.LoadCertificate`), as net10 does; a PFX is rejected with
`Fido2VerificationException` (`InvalidAttestation`) without being imported. The PEM import for x5u (8.8) uses the
same check. `Microsoft.Bcl.Cryptography` (which has `X509CertificateLoader` downlevel) is a cryptography package
and was not used.

### 8.8 CRLs and the MDS BLOB signature

- CRL parsing and verification differ in two old-target lines, `X500DistinguishedName(byte[])` and
  `new BigInteger(cert.GetSerialNumber())` instead of `SerialNumberBytes` (the same two's-complement octets,
  least significant first), and use the `VerifyData` overloads from 8.2/8.3. The result was identical to net8 on real
  FIDO CRLs and on generated RSA and P-256/384/521 CRLs (stale, tampered, wrongly signed, revoked/not revoked); a
  net472 test covers serial numbers with the top bit set.
- The synchronous CRL download (`HttpClient.Send`) is `Task.Run(() => SendAsync(…)).GetAwaiter().GetResult()` on
  the old target. It keeps the timeout and the size cap, and it cannot deadlock under the ASP.NET synchronization
  context.
- The BLOB JWT is validated by Microsoft.IdentityModel.JsonWebTokens 8.2.0, whose net472 asset an MVC 5
  application loads anyway. It behaved identically to net8 on all nine allowed algorithms and on eleven rejection
  cases (alg none, HS256 key confusion, tampering, foreign key, wrong key type, algorithm outside the allow-list,
  truncated and DER-encoded ES256).
- x5u chains (D12): since 2026-12-09 `ImportFromPem` reads the text with BouncyCastle's `PemReader` (until then a
  port of `PemEncoding.TryFind`, which matched net8 on 20 PEM cases). It imports the CERTIFICATE blocks that have
  no RFC 1421 headers, applies the X.509-only check from 8.7 to each, and adds nothing when anything fails;
  BouncyCastle's `IOException` becomes `CryptographicException`, which the repository turns into
  `Fido2MetadataException`. Compared with .NET 8's `ImportFromPem` on 30 edge cases (pinned in a net472 test):
  - 15 identical: valid chains, CRLF, base64 on one line, text around the blocks, other and lower-case labels,
    blocks with headers, PFX or garbage in a CERTIFICATE block;
  - 8 stricter: a malformed block anywhere (missing or mismatched END line, bad base64, dashes at the end of the
    text) refuses the whole chain, where .NET skips that block and keeps the others;
  - 7 more tolerant of the boundary lines (any run of dashes, extra white space before the label, characters after
    the END label, control characters inside the base64), where .NET skips the block. A certificate read from such
    a block still has to be X.509 and to pass the chain check to the pinned MDS root, so this changes which text is
    read, not what is trusted.

  The real MDS3 BLOB uses x5c.

## 9. JSON, packages, HTTP and the public API

### 9.1 System.Text.Json

- Both serializer contexts are attribute-only with default options; the old target uses the source generator
  from the System.Text.Json package.
- Output and parsing were compared on net8 (in-box STJ 8), net10 (in-box STJ 10) and net472 (STJ 10.0.15
  package): 140 cases built from the real Models sources and clientDataJSON-shaped input. Identical, except that
  doubles are written with G17 on .NET Framework (doubles occur only in descriptive metadata fields, which the
  library never serializes) and that the "missing required property" message text matches net10 rather than net8.
- Untrusted-input parsing is identical on all three: duplicate keys, BOM, invalid UTF-8, lone surrogates, depth
  limit 64, trailing data and type mismatches.
- **Trap fixed.** System.Memory's `Base64.DecodeFromUtf8` does not skip whitespace, unlike net8, and
  `Base64UrlConverter` ignores the `OperationStatus`. With `EnableRelaxedDecoding` and standard Base64 containing
  whitespace, the old target would silently have returned *truncated* data. The old-target branch skips whitespace
  exactly like net8 and refuses anything but `OperationStatus.Done`.

### 9.2 Packages (D11)

Central package management stays. New `PackageVersion` entries, referenced only from old-target conditions:

| Package | Version | Used by |
|---|---|---|
| System.Text.Json | 10.0.15 | Models, Fido2 |
| System.Collections.Immutable | 10.0.15 | Models (`FrozenDictionary`) |
| Microsoft.Bcl.HashCode | 6.0.0 | Models (`HashCode`) |
| System.ComponentModel.Annotations | 5.0.0 | Models (DataAnnotations attributes on netstandard2.0) |
| System.Formats.Asn1 | 10.0.15 | Fido2 |
| System.Net.Http.Json | 10.0.15 | Fido2 (`ReadFromJsonAsync`) |
| Microsoft.Bcl.TimeProvider | 10.0.15 | Fido2 (`TimeProvider` is in the public API) |
| BouncyCastle.Cryptography | 2.7.0 | Fido2 (Ed25519, PEM, ECDSA signature encoding) |
| PolySharp | 1.17.1 | Models, Fido2, Development, Fido2.Tests (build only) |
| Newtonsoft.Json | 13.0.1 | Fido2.Tests on net472 (on .NET Core it arrives from the test host) |
| Microsoft.Extensions.Caching.Memory, .DependencyInjection, .Logging, .Options.ConfigurationExtensions | 9.0.0 | Fido2.Tests on net472 (D9) |

- `System.Net.Http` is a .NET Framework assembly. It reaches the net472 build as a framework-assembly reference
  of Microsoft.Extensions.Http, Microsoft.IdentityModel.Logging and System.Net.Http.Json; no explicit
  `<Reference>` was needed.
- **Shared pins stay as they are**: Microsoft.Bcl.Memory 9.0.14, System.Formats.Cbor 9.0.24 (already patched for
  GHSA-vmv3-wvjp-wqpj), Microsoft.Extensions.Http and Microsoft.Extensions.Logging.Abstractions 9.0.0, and
  Microsoft.IdentityModel.JsonWebTokens 8.2.0. All have .NET Framework assets, so both targets use the same
  versions. Note for later: the 8.0 and 9.0 package lines are out of support; the old target alone could move to
  10.0.x with a conditional `<PackageVersion Update=…>`.
- `IsTrimmable` stays `true` for net8/net10 and is `false` on the old targets (in `Polyfills.props`).

### 9.3 HTTP and MDS

An end-to-end harness of about 45 scenarios ran through the public API against a local server in Stage 0: MDS
fetch, 304, rollback, retries on 429/503, cancellation, revocation, x5u, the CRL download under a single-threaded
context, and the Convenience Metadata Service. The old target behaved like net8, except for the 429 message text
(5.4), the inner exception on cancellation, and the AIA download, which `LegacyX509Chain` removes.

### 9.4 `ConfigureAwait` and classic ASP.NET hosting (D10)

40 of the 47 `await`s in the library have no `ConfigureAwait(false)`. If an MVC 5 application *blocks* on a
library task (`.Result`, `.Wait()`), it can deadlock under the classic ASP.NET synchronization context (shown with
an emulated single-threaded context). Adding `ConfigureAwait(false)` everywhere would change behaviour too — the
application's own callbacks (for example `IsCredentialIdUniqueToUserAsync`) would run without
`HttpContext.Current` — and would change net8 code. Nothing was changed: MVC 5 hosts must use `async` controller
actions and never block on library tasks (section 12). The library's own blocking call, the CRL download, uses
`Task.Run`.

### 9.5 Public API differences on the old target (D5)

`Fido2Configuration.Origins` and `FullyQualifiedOrigins`, `SecurePaymentConfirmationExpectations.Origins`, and the
protected `AuthenticatorResponse.BaseVerify` parameter use `IReadOnlySet<string>`, which does not exist downlevel.
An internal polyfill cannot appear in public signatures, and a public `IReadOnlySet<T>` would not be implemented by
`HashSet<T>`. On the old target the type is `ISet<string>`. `HashSet<string>` stays assignable, and `Contains`,
`Count` and the comparer behave the same, so the origin checks keep their semantics.

## 10. What works differently from net8

| Area | net8/net10 | Old target |
|---|---|---|
| Ed25519 (EdDSA -8, -19) | NSec/libsodium | BouncyCastle 2.7.0 with full A and R validation. Never accepts what libsodium rejects; rejects signatures under public keys with a small-order component, which libsodium accepts when the cofactorless equation holds (18 of 176 edge vectors). |
| ML-DSA | verified on net10 | `UnimplementedAlgorithm` (as on net8) |
| Certificate chains | managed `X509Chain`, `CustomRootTrust`, no downloads | crypt32 exclusive-root engine, no downloads; the same decisions on Windows. Windows only (`PlatformNotSupportedException` elsewhere), full trust required. Stricter: cache-only URL retrieval and the raw-status check (8.6). Unsupported chain policies throw instead of being approximated. |
| Certificates from x5c, MDS roots, x5u | net8 also accepts PFX | X.509 content only (as net10) |
| ECDSA DER signatures | accepts an unpadded negative INTEGER that fits the field | BouncyCastle, canonical DER only: rejects that form (7 of 436 vectors); input longer than the largest valid signature is refused before parsing (8.2) |
| x5u PEM chains | RFC 7468; malformed blocks are skipped | BouncyCastle `PemReader`: a malformed block refuses the whole chain; more tolerant boundary lines (8.8) |
| EC curve identification | by OID | by OID, with the OID value restored from the friendly name |
| RSA/ECDSA keys | platform default (CNG on Windows) | explicit `RSACng`/`ECDsaCng` |
| SHA-2 hashing | CNG | CAPI `SHA*CryptoServiceProvider` through `IncrementalHash` |
| `Fido2Configuration.Origins` and the other three set-typed members | `IReadOnlySet<string>` | `ISet<string>` |
| MDS throttling message | "429 TooManyRequests" | "429 429" |
| JSON doubles | shortest round-trip | G17 (descriptive metadata only) |
| secp256k1 before Windows 10 | — | refused by CNG (`PlatformNotSupportedException`); not tested |
| `DisableNSec=true` | no NSec, EdDSA refused | no NSec, EdDSA refused; BouncyCastle stays (PEM, ECDSA encoding) |

## 11. Tests on net472

### Fido2.Models.Tests

`net472` added on Windows; nothing else. 17 of 17 pass on net8.0, net10.0 and net472.

### Fido2.Tests: project changes (net472 only)

- `LangVersion 14` and PolySharp with its own allow-list (the generated types are internal to each assembly).
- No `Microsoft.AspNetCore.App` framework reference and no `Fido2.AspNet` project reference.
- **D9:** the `Src/Fido2.AspNet/*.cs` files except `WellKnownWebAuthnEndpointRouteBuilderExtensions.cs` are compiled
  into the test assembly as linked files, with the Microsoft.Extensions.* packages they need. All MDS tests run on
  net472 without edits; Fido2.AspNet itself is not ported.
- BouncyCastle.Cryptography and Newtonsoft.Json; `<Using Include="System.Net.Http" />`.
- `Tests/Fido2.Tests/Net472/`, compiled for net472 only:
  - `BclShims.cs`: test-side BCL gaps as static extension members and classic extensions (`File.ReadAllTextAsync`,
    `Stream.Write(span)`, `SerialNumberBytes`, `ExportCertificatePem` (written by BouncyCastle's `PemWriter`), a
    non-generic `TaskCompletionSource`, the
    `Reverse<T>(T[])` overload, …). What the library already provides through `InternalsVisibleTo` is not
    duplicated.
  - `Pki.cs`: the .NET 7 PKI builders the tests use (`CertificateRevocationListBuilder`,
    `X509AuthorityKeyIdentifierExtension`, `X509AuthorityInformationAccessExtension`, DER output for
    `ECDsa.SignData`), built since 2026-12-09 from BouncyCastle's ASN.1 types (`AuthorityKeyIdentifier`,
    `AuthorityInformationAccess`, `CrlDistPoint`, `X509V2CrlGenerator`, `StandardDsaEncoding`), with signatures
    from the platform keys through `X509SignatureGenerator`. A test checks them against bytes produced by the real
    .NET 8 APIs.
  - `NSecShim.cs`: an NSec-shaped Ed25519 *signing* helper (`Key.Create/Import/Export`,
    `SignatureAlgorithm.Ed25519.Sign`) over BouncyCastle, so the EdDSA tests stay unchanged. Verification always goes
    through the library.
  - `TestEnvironment.cs`: a `[ModuleInitializer]` that maps the parameterless `RSA.Create()` to `RSACng` inside the
    test process (108 test-helper sites need a PSS-capable key).
  - `NetFrameworkPortTests.cs`: the new tests below.

### Edits to existing test files (none changes an assertion)

- `L3SpecTestVectorTests.cs:76`: the expected AAGUID is computed with `GuidPolyfills.CreateBigEndian` instead of the
  `Guid(span, bigEndian)` constructor; the same value, the same assertion.
- `Attestation/Apple.cs` (bundled Apple WebAuthn root test): builds its chain with `LegacyX509Chain` and sets
  `DisableCertificateDownloads`, which the fail-closed policy check requires; the same assertion.
- `Fido2ConfigurationTests.cs`: the `LinkedHashSet` helper implements `ISet<string>` on net472 (follows D5).
- `Attestation/Tpm.cs:5870`: `.AsSpan(0, 7).ToArray()` instead of an array range.

### New tests (net472 only, so the net8/net10 counts stay as in section 2)

`NetFrameworkPortTests`, 27 methods and 34 test cases (23 and 26 before 2026-12-09):

| Area | Tests |
|---|---|
| Chains (`LegacyX509Chain`, D4) | accepts a chain to the configured root; rejects a foreign root, a self-signed leaf, a partial chain, an expired leaf (and status texts carry no trailing line break), a look-alike intermediate (and builds through the genuine one when both are present); a chain trusted only by Windows is rejected with an unrelated anchor and with an empty anchor list (precondition: it builds in System mode); `ValidateTrustChain` accepts a declared root or intermediate anchor and rejects others; unsupported policies throw |
| Signatures and keys (D6, D7) | the 176 Ed25519 edge vectors, with libsodium's verdicts except the 18 small-order-key cases, which are asserted as rejected; 436 ECDSA DER vectors with net8 results except the 7 D7 cases, which are asserted as rejected; a signature of 200,000 nested SEQUENCEs is refused without parsing; 89 RSA vectors with net8 results; library RSA keys are `RSACng` and verify PS256 even with `RSA.Create()` mapped back to `RSACryptoServiceProvider`; library EC keys are `ECDsaCng`; curve identification of certificate keys on P-256, P-384, P-521 and secp256k1 |
| Untrusted input (D8, D12, 9.1) | PFX in attestation data is rejected; `ImportFromPem` skips non-certificate blocks and blocks with headers, refuses a PFX inside a CERTIFICATE block and any malformed block without adding anything, and gives the outcomes of 8.8 on the 30 edge cases; relaxed Base64 with whitespace decodes in full |
| Polyfill semantics | CRL revocation with a serial number whose top bit is set; hex conversions; big-endian GUIDs; `EnumerateLines` |
| Test-only stand-ins | the `Pki.cs` builders reproduce the .NET 8 output byte for byte (AKI, AIA, CDP, CRL contents), and the DER `SignData` output round-trips through the library's converter |

Test data in `Tests/Fido2.Tests/TestFiles/netframework/`: `ed25519-edge-vectors.tsv` (176, libsodium verdicts
through NSec 25.4.0 on net8), `ecdsa-der-vectors.tsv` (436) and `rsa-vectors.tsv` (89) with net8 results, and
`pki-builders-net8.tsv` (net8 output of the .NET 7+ PKI APIs for fixed inputs).

### Results

| Target | Passed | Failed | Skipped | Total |
|---|---:|---:|---:|---:|
| net472 | 1138 | 1 | 0 | 1139 |

1139 = the 1105 existing tests (as on net8) + 34 new (1131 and 26 before 2026-12-09). The one failure is `TestAppleAppAttestProd`, for the same
locale reason as on net8 and net10. No test was skipped, removed or loosened. The run left no CNG key files and no
URL-cache entries behind.

## 12. Requirements for the consuming MVC 5 application

- .NET Framework 4.7.2 or later on Windows 10 / Server 2016 or later (secp256k1 and the chain flags were verified
  on Windows 11 only), with **full trust** (P/Invoke into crypt32).
- **Compiler: Roslyn 4.4 or later (Visual Studio 2022 17.4+).** Older compilers, such as Roslyn 4.1/4.2, fail with
  CS0619 when constructing any type that has `required` members, and setting `init` members needs C# 9 or later
  (C# 7.3 gives CS8370). Razor views compiled at run time through Microsoft.CodeDom.Providers.DotNetCompilerPlatform
  4.1.0 (Roslyn 4.1) must not construct such types; construct Fido2 types in compiled C# code.
- `<httpRuntime targetFramework="4.7.2" />` or later, `async` controller actions, and no blocking on library tasks
  (9.4).
- `Fido2MetadataServiceRepository` (it keeps ETag and rollback state) and `ConvenienceMetadataService` should be
  singletons, and the MDS refresh should run outside the request path. There is no production `IMetadataService`
  outside Fido2.AspNet, which needs ASP.NET Core: an MVC 5 host must provide its own.
- BouncyCastle: the application already uses BouncyCastle.Cryptography 2.7.0, the same package, which the net472
  `Fido2` needs in every build (also with `DisableNSec=true`). Portable.BouncyCastle
  or BouncyCastle 1.8.x (assembly `BouncyCastle.Crypto`) in the same application would cause CS0433 in the
  application's own code.

**Packages.** A net472 console application referencing only `Fido2` 4.0.0-beta3-netfx.1 from `./artifacts`,
restored into an empty package cache, resolved these 34 packages:

| Package | Version |
|---|---|
| Fido2 | 4.0.0-beta3-netfx.1 |
| Fido2.Models | 4.0.0-beta3-netfx.1 |
| BouncyCastle.Cryptography | 2.7.0 |
| Microsoft.Bcl.AsyncInterfaces | 10.0.15 |
| Microsoft.Bcl.HashCode | 6.0.0 |
| Microsoft.Bcl.Memory | 9.0.14 |
| Microsoft.Bcl.TimeProvider | 10.0.15 |
| Microsoft.Extensions.Configuration.Abstractions | 9.0.0 |
| Microsoft.Extensions.DependencyInjection | 9.0.0 |
| Microsoft.Extensions.DependencyInjection.Abstractions | 9.0.0 |
| Microsoft.Extensions.Http | 9.0.0 |
| Microsoft.Extensions.Logging | 9.0.0 |
| Microsoft.Extensions.Logging.Abstractions | 9.0.0 |
| Microsoft.Extensions.Options | 9.0.0 |
| Microsoft.Extensions.Primitives | 9.0.0 |
| Microsoft.IdentityModel.Abstractions | 8.2.0 |
| Microsoft.IdentityModel.JsonWebTokens | 8.2.0 |
| Microsoft.IdentityModel.Logging | 8.2.0 |
| Microsoft.IdentityModel.Tokens | 8.2.0 |
| System.Buffers | 4.6.1 |
| System.Collections.Immutable | 10.0.15 |
| System.ComponentModel.Annotations | 5.0.0 |
| System.Diagnostics.DiagnosticSource | 9.0.0 |
| System.Formats.Asn1 | 10.0.15 |
| System.Formats.Cbor | 9.0.24 |
| System.IO.Pipelines | 10.0.15 |
| System.Memory | 4.6.3 |
| System.Net.Http.Json | 10.0.15 |
| System.Numerics.Vectors | 4.6.1 |
| System.Runtime.CompilerServices.Unsafe | 6.1.2 |
| System.Text.Encodings.Web | 10.0.15 |
| System.Text.Json | 10.0.15 |
| System.Threading.Tasks.Extensions | 4.6.3 |
| System.ValueTuple | 4.6.2 (no assembly on net472; part of the framework) |

Framework assemblies referenced through these packages: `System`, `System.Core`, `System.Net.Http`,
`System.Numerics`, `System.ComponentModel.DataAnnotations`, `Microsoft.CSharp` and `System.ValueTuple`, all part of
.NET Framework 4.7.2.

**Binding redirects** generated for that application (copy into `web.config` if the project does not generate
them; if the application uses newer versions of these packages, use those versions):

```xml
<runtime>
  <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
    <dependentAssembly>
      <assemblyIdentity name="Microsoft.Bcl.AsyncInterfaces" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-10.0.0.15" newVersion="10.0.0.15" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="Microsoft.Bcl.TimeProvider" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-10.0.0.15" newVersion="10.0.0.15" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Buffers" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-4.0.5.0" newVersion="4.0.5.0" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Collections.Immutable" publicKeyToken="b03f5f7f11d50a3a" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-10.0.0.15" newVersion="10.0.0.15" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.ComponentModel.Annotations" publicKeyToken="b03f5f7f11d50a3a" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-4.2.1.0" newVersion="4.2.1.0" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Memory" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-4.0.5.0" newVersion="4.0.5.0" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Runtime.CompilerServices.Unsafe" publicKeyToken="b03f5f7f11d50a3a" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-6.0.3.0" newVersion="6.0.3.0" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Text.Encodings.Web" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-10.0.0.15" newVersion="10.0.0.15" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Text.Json" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-10.0.0.15" newVersion="10.0.0.15" />
    </dependentAssembly>
    <dependentAssembly>
      <assemblyIdentity name="System.Threading.Tasks.Extensions" publicKeyToken="cc7b13ffcd2ddd51" culture="neutral" />
      <bindingRedirect oldVersion="0.0.0.0-4.2.4.0" newVersion="4.2.4.0" />
    </dependentAssembly>
  </assemblyBinding>
</runtime>
```

With these, the application ran on .NET Framework 4.8.1 (x64): it serialized credential-creation options, verified
an RFC 8032 Ed25519 signature (and rejected a tampered copy), an ES256 DER signature and a PS256 signature — the
latter although `RSA.Create()` in that process is `RSACryptoServiceProvider` — and every assembly reachable from
Fido2 and Fido2.Models loaded. On this machine `Microsoft.Bcl.HashCode` 6.0.0.0 is also installed in the GAC (by
another product), so it loaded from there; the package copies it to `bin` as well.

## 13. Results against the acceptance criteria

| Criterion | Result |
|---|---|
| `dotnet build fido2-net-lib.sln -c Release` | Passes: 0 warnings, 0 errors (all 14 projects, all targets) |
| net8.0 and net10.0 test counts equal the baseline | Yes, for all five test projects: Fido2.Tests 1104/1105 and 1113/1114 (the same locale failure), Models.Tests 17/17, Ctap2.Tests 102/102, AspNet.Tests 19/19, BlazorWebAssembly.Tests 8/8 |
| net472 results | Fido2.Models.Tests 17 passed of 17. Fido2.Tests 1138 passed, 1 failed (locale), 0 skipped of 1139 after the 2026-12-09 revision (section 11) |
| Attestation, assertion, key (incl. EdDSA) and MDS tests pass on net472 | Yes, all of them |
| net8.0/net10.0 unchanged | The six net8.0/net10.0 assemblies (Models, Fido2, Development) are identical, IL and metadata, to a build of the unchanged HEAD sources, except `AssemblyInformationalVersion`, to which the repository build appends the commit hash (`+c424274…`) |
| Packages | `artifacts/Fido2.Models.4.0.0-beta3-netfx.1.nupkg` (`lib/netstandard2.0`, `lib/net8.0`, `lib/net10.0`) and `artifacts/Fido2.4.0.0-beta3-netfx.1.nupkg` (`lib/net472`, `lib/net8.0`, `lib/net10.0`, `build/fido2.targets`). The net472 group has BouncyCastle.Cryptography 2.7.0 and no NSec; the net8/net10 groups are as before. No PolySharp dependency. Packed before the 2026-12-09 revision: their net472 `Fido2.dll` still has the ported PEM and DER code |
| `DisableNSec=true` | Builds for all three targets without warnings; EdDSA refused everywhere; since 2026-12-09 the net472 build references BouncyCastle (8.4) |
| Documentation | This file, and a note in `building-without-nsec.md` |
| Git | Nothing committed, pushed or tagged; no pull request or issue; `dotnet nuget push` not used |

## 14. Answers to the task's inventory

1. **`CustomTrustStore`/`CustomRootTrust`: 9 lines in 4 files, confirmed.** Eight code lines
   (`AndroidSafetyNet.cs:237-238`, `Apple.cs:133-134`, `AppleAppAttest.cs:76-77`, `CryptoUtils.cs:113-114`) and one
   XML-doc `cref` (`CryptoUtils.cs:80`). The same four files plus the two MDS repositories also set
   `DisableCertificateDownloads` (6 sites). Implemented with `LegacyX509Chain`: an explicit `RawData` anchor check,
   a raw-status check, and an exclusive root store, with the negative tests asked for (foreign root, self-signed
   leaf, root only in the system store) and more (section 11).
2. **NSec → BouncyCastle.** NSec appears in `Fido2.csproj` and `CredentialPublicKey.cs` (and in a comment in
   `COSETypes.cs`). The existing EdDSA tests (COSE -8 and -19) are unchanged and pass on net472; Ed448 stays
   unsupported; ML-DSA stays net10-only.
3. **Missing BCL APIs.** Appendix A lists all 48 groups from the trial compile; every one is covered by a polyfill
   or a narrow `#if` (sections 5.2, 5.3 and 7.2). Not used anywhere in Models or Fido2: `CryptographicOperations`,
   `ImportSubjectPublicKeyInfo`. `X509CertificateLoader` is used at one site, already under
   `#if NET9_0_OR_GREATER`.
4. **Language.** PolySharp rather than hand-written internal attribute files: nothing ships, the allow-list fails
   the build when a type is missing, and hand-written files produced CS0436 errors with the `InternalsVisibleTo`
   test project. No default interface members; no generic attributes outside the existing
   `#if NET9_0_OR_GREATER` code.
5. **Other.** The STJ source generator comes from the System.Text.Json 10.0.15 package; Base64Url from
   Microsoft.Bcl.Memory 9.0.14 (already a shared dependency); ASN.1 from the System.Formats.Asn1 10.0.15 package;
   `FrozenDictionary` from System.Collections.Immutable 10.0.15; `IsTrimmable` only for net8/net10; all versions in
   `Directory.Packages.props`.

## 15. Not verified, and environment notes

Everything was run on Windows 11 Pro 10.0.26300, x64, with the .NET Framework 4.8.1 runtime (4.8.10009) and
SDK 11.0.100. Not verified:

- a real .NET Framework 4.7.2 runtime (only 4.8.1, an in-place update of 4.7.2, was available);
- Windows 7 SP1, 8.1, Server 2012 R2 and 2016 (`CERT_CHAIN_DISABLE_AIA`, secp256k1 before Windows 10);
- a 32-bit process for the final code (Stage 0 chain experiments ran in x86 too);
- FIPS mode;
- full IIS, and a real browser with a real authenticator. Since 2026-12-09 the ASP.NET MVC 5 demo in
  `DemoNetFramework/` (section 18) covers a classic (non-SDK) MVC 5 project on IIS Express with the real
  `AspNetSynchronizationContext`, driven by a scripted client with a software authenticator;
- building the net472 target on Linux through the reference-assembly package.

Environment: restores used a copy of `nuget.config` with `<clear />` (NU1507 with this machine's user-level feeds),
and `TestAppleAppAttestProd` fails on every target because of the Polish OS display language. On 2026-12-09 the
repository's own `nuget.config` first got that `<clear />`, so that Visual Studio restores as well (it failed in all
14 projects with NU1507 before, at HEAD too); with it, Visual Studio 2026 18.12.1's MSBuild builds the solution with
0 errors and 0 warnings. The same day the `<clear />` was replaced by package source mapping, so the user-level and
machine-wide feeds (among them the company "RMS" feed) are visible in the repository again: every package maps to
nuget.org except `RMS.*`, which maps to "RMS" only. Restore of the solution then passes with Visual Studio's MSBuild
and with `dotnet restore`, without NU1507; with the sources cleared (a machine without the "RMS" feed) restore
passes as well, the "RMS" mapping just matching nothing. The mapping names this fork's feed and should not go
upstream.

## 16. Pre-existing observations (not changed by this port)

- `TestAppleAppAttestProd` depends on the OS display language.
- `Tests/Fido2.Tests/Fido2.Tests.csproj` uses `$(NoWarm)` (typo) in `NoWarn`, which resets the inherited list.
- CLAUDE.md says C# 12; `Directory.Build.props` sets 13.
- `Fido2MetadataServiceRepository`'s manual chain branch accepts a one-element chain (signing certificate equal
  to the pinned root), while its platform-trusted branch rejects it.
- `ConformanceMetadataRepository` fetches CRLs named by certificates before the root pin is checked, and it
  passes no `ValidAlgorithms` to the JWT handler.
- An OKP key with an `x` that is not 32 bytes throws a raw `FormatException`. COSE alg -19 does not check `crv`.
- An off-curve EC2 key throws `PlatformNotSupportedException` on Windows rather than
  `Fido2VerificationException`.
- `AuthenticatorStatus` accepts undefined numeric values; on net10, `JsonStringEnumConverter` also accepts
  undefined integers that net8 rejects.
- On net8, a PFX passed in x5c is accepted, and its private key is persisted in the user profile.
- `Fido2UserTests` sets the static `Base64UrlConverter.EnableRelaxedDecoding` and leaves it `true`.

## 17. Revision 2026-12-09: BouncyCastle instead of ported code

Request: replace with BouncyCastle.Cryptography 2.7.0 whatever in the new files can use it, and harden where
BouncyCastle needs it. net8.0/net10.0 are untouched: every change is in net472-only code, in net472-conditioned
project items, or in comments.

**Moved to BouncyCastle**

| Where | Before | Now | Hardening added |
|---|---|---|---|
| `Fido2/SignaturePolyfills.cs` (D7) | port of net8's DER→P1363 converter on `AsnReader` | `StandardDsaEncoding.Decode` + `PlainDsaEncoding.Encode` with the curve order | length cap before parsing (stack exhaustion); any exception → `false`; unknown curve → `false` (8.2) |
| `Fido2/PemCertificatePolyfills.cs` (D12) | port of `PemEncoding.TryFind` | `Utilities.IO.Pem.PemReader` | `IOException` → `CryptographicException`; exact `CERTIFICATE` label; header blocks skipped; X.509-only content; all-or-nothing, with the added certificates disposed (8.8) |
| `Tests/Fido2.Tests/Net472/Pki.cs` | AKI, AIA, CDP and CRL builders and the DER signature encoder on `AsnWriter` | BouncyCastle ASN.1 types and `X509V2CrlGenerator`, signed through the platform key | byte-identical to .NET 8 (`pki-builders-net8.tsv`); `X509V2CrlGenerator.AddExtension(..., byte[])` wraps the value in a second OCTET STRING, so the parsed structure is passed |
| `Tests/Fido2.Tests/Net472/BclShims.cs` | `ExportCertificatePem` by hand | `PemWriter`, in the .NET 5 format | — |
| `Src/Fido2/Fido2.csproj` | BouncyCastle unless `DisableNSec=true` | BouncyCastle on net472 always | — |

**Considered and kept**

| Where | BouncyCastle counterpart | Why it stays |
|---|---|---|
| `Common/*` (hex, Base64, collections, tasks, `ArrayBufferWriter`, ...) | `Utilities.Encoders.Hex`/`Base64` at most | Not cryptography. `Common/` is compiled into Fido2.Models (netstandard2.0), which would gain a 6 MB cryptography dependency for hex, and BouncyCastle's encoders have other contracts (lower-case hex, other exceptions, no `IsValid`). |
| `Common/CryptographyPolyfills.cs` | `DigestUtilities`, `SecureRandom` | A step back, not a gain: the platform hashes (CAPI) are the operating system's validated implementation, BouncyCastle's are managed code without FIPS validation, and `SecureRandom` is a DRBG seeded from the same OS generator the code calls today. Also compiled into Fido2.Models. |
| `Fido2/CngKeyPolyfills.cs` | `DotNetUtilities.ToRSA` | It returns `RSACryptoServiceProvider`, the type the file exists to avoid (no PSS). Moving the verification itself to BouncyCastle would break the "ECDSA/RSA on CNG" rule and need `#if` blocks in the shared signature code. |
| `Fido2/LegacyX509Chain.cs` | `PkixCertPathBuilder` / `PkixCertPathValidator` (they never download) | Not a drop-in: it returns its own path type instead of `X509Chain`, so the anchor loop, the pins and the CRL code would need a second version; it has no Windows root store for the MDS System-trust mode; it verifies the chain signatures itself instead of CNG; and it would give up the parity with net8 that the crypt32 engine has by construction, in the most security-sensitive component. |
| `Common/X509Polyfills.cs` (`LoadCertificate`) | `X509CertificateParser` | It also accepts PKCS#7, which is what the check refuses. |
| `Fido2/Ed25519PublicKey.cs`, `Tests/Fido2.Tests/Net472/NSecShim.cs` | — | Already BouncyCastle; the A and R validation is the hardening that BouncyCastle's own `Ed25519.Verify` lacks (8.4). |
| `Fido2/HttpPolyfills.cs`, `Fido2/X509ChainTrustMode.cs`, the rest of `BclShims.cs` | — | No BouncyCastle counterpart. |

**Verification (2026-12-09)**

- Fido2.Tests built for net8.0, net10.0 and net472 with its dependencies: 0 warnings, 0 errors; `dotnet format
  --verify-no-changes` clean for the changed files.
- Fido2.Tests: net472 1138 passed, 1 failed (`TestAppleAppAttestProd`, locale) of 1139; net8.0 1104 of 1105 and
  net10.0 1113 of 1114, as before. No CNG key files were left behind.
- `DisableNSec=true` in a scratch copy: see 8.4.
- PEM: the 30-case comparison with .NET 8 in 8.8 was run on net8 with BouncyCastle and gave the same outcomes as
  the net472 test.
- Not repeated: the full solution build, the IL comparison of the net8.0/net10.0 assemblies (their compile inputs
  did not change), the consumer check of section 12, and packing (`./artifacts` predates this revision).

## 18. ASP.NET MVC 5 demo (2026-12-09)

`DemoNetFramework/` is a classic ASP.NET MVC 5 web application on .NET Framework 4.8 that uses the net472 builds
through project references: registration and sign-in with a passkey (the "passwordless" scenario of `Demo/`), and a
dashboard. Its `README.md` explains how to run it and what is simplified. Choices:

- A classic (non-SDK) web project, like an existing MVC 5 application, with its own `DemoNetFramework.sln`: the dotnet
  CLI cannot build classic web projects, so `fido2-net-lib.sln` stays buildable with `dotnet build`.
- Its own `Directory.Build.props` and `Directory.Packages.props` stop the root ones (SDK-style settings, central
  package management) from applying to it. Packages: Microsoft.AspNet.Mvc 5.3.0 and
  Microsoft.CodeDom.Providers.DotNetCompilerPlatform 4.1.0, both approved explicitly because their last stable releases
  are older than two years. At build time the CodeDom package adds the VB compiler entry to `Web.config` itself.
- No `var`, a thin controller over `PasskeyService`, view models, UTF-8 files with a BOM; JSON through System.Text.Json
  (`JsonText`), because MVC 5's JavaScriptSerializer does not understand the Fido2 types.

Verified on 2026-12-09: Visual Studio 2026 MSBuild builds the demo solution, views included (`MvcBuildViews`), with 0
warnings and 0 errors; the binding redirects in `Web.config` cover every version mismatch in `bin` (10 assemblies).
On IIS Express, a scripted client acting as a browser with a software P-256 authenticator
(`DemoNetFramework/EndToEnd/EndToEnd.cs`, run with `dotnet run EndToEnd.cs`) passed all 19 checks:
registration and sign-in (a DER ECDSA signature, so the BouncyCastle conversion of section 8.2 on .NET Framework), the
dashboard with a Polish display name intact, and refusal of a replayed assertion, a tampered signature, an assertion
and a registration from another origin, another user's passkey, and a signature of 200,000 nested SEQUENCEs, after
which the site still answered. Not verified: a real browser with a real authenticator, and full IIS.

## 19. RMS packages (2026-12-09)

The fork publishes the libraries to the company's Azure DevOps Artifacts feed ("RMS") under its own package IDs, so
that they can never be mistaken for, or resolved instead of, the upstream `Fido2` packages on nuget.org:

| Project | Package ID | Contents |
|---|---|---|
| `Src/Fido2.Models` | `RMS.Fido2.Models` | `lib/netstandard2.0`, `lib/net8.0`, `lib/net10.0` |
| `Src/Fido2` | `RMS.Fido2` | `lib/net472`, `lib/net8.0`, `lib/net10.0`, `build/RMS.Fido2.targets`; depends on `RMS.Fido2.Models` |

- Only `<PackageId>`, `<Description>` (which says it is the RMS fork) and `<Copyright>` are set, at the end of the two
  project files. Assembly names and namespaces are unchanged, so code that uses the library does not change; only the
  package reference does. The copyright line is the upstream MIT notice, which the license requires to keep.
- `build/fido2.targets` (error FI0404 for net461/net462) is packed as `build/$(PackageId).targets`: NuGet imports only
  the file named after the package ID. A net46x project gets NU1202 at restore anyway, because the package has no
  asset below net472.
- Fido2.AspNet and Fido2.BlazorWebAssembly are not published by the fork; if they were packed, they would depend on the
  RMS IDs.
- Versions: the upstream prefix with an RMS suffix, `4.0.0-beta3-rms.N`; raise N for every build pushed to the feed
  (a version cannot be pushed twice). Commit before packing: the package records the commit it was built from.

Packing (Windows, .NET 10 SDK; Fido2.Models first, both with the same suffix):

```powershell
dotnet pack Src\Fido2.Models\Fido2.Models.csproj -c Release -o artifacts -p:VersionSuffix=rms.1
dotnet pack Src\Fido2\Fido2.csproj -c Release -o artifacts -p:VersionSuffix=rms.1
```

Pushing, from the repository root (the "RMS" source comes from the user-level `nuget.config`, section 15), with the
credentials already used to restore from RMS:

```powershell
dotnet nuget push "artifacts\RMS.*-rms.1.nupkg" --source RMS --api-key az --interactive
```

Verified on 2026-12-09 with `4.0.0-beta3-rms.1`: both packages packed without warnings; the nuspecs carry the IDs, the
MIT license, the copyright line and the dependencies above (net472: `RMS.Fido2.Models`, BouncyCastle.Cryptography
2.7.0 and the .NET Framework packages of section 12; net8.0/net10.0 as upstream, with NSec). A net472 console
application restored from the packages (and nuget.org) into an empty package folder imported `build/RMS.Fido2.targets`,
built with Visual Studio 2026's MSBuild without warnings, generated its binding redirects, including System.Memory,
and on .NET Framework 4.8 serialized credential-creation options and verified an ES256 DER signature (and rejected a
tampered one). Restoring packages into a folder inside a project directory breaks that check: SDK-style projects add
every file under the project directory as an item, so the net8.0/net10.0 assemblies of the packages took part in
reference resolution and the System.Memory redirect was not generated.

## Appendix A. Trial compile: missing APIs and language features in the libraries

Fido2.Models, Fido2 and Fido2.Development, for `netstandard2.0` and `net472`. Rows that come from compiler
attributes are covered by PolySharp; the rest by sections 5, 7, 8 and 9. "both" means both old targets fail.

| Missing API or language feature | Sites | Fails on | Locations |
|---|---:|---|---|
| init accessors / records: `IsExternalInit` | 143 | both | 28 files, e.g. `Src/Fido2.Models/AuthenticatorAssertionRawResponse.cs:19`, `Src/Fido2/AppAttest/AppAttestKey.cs:49` … |
| `System.ComponentModel.DataAnnotations` (`[Required]`, `[MinLength]`, `[MaxLength]`) | 35 | both | 7 files, e.g. `Src/Fido2.Models/AuthenticatorAssertionRawResponse.cs:3`, `Src/Fido2.Models/Objects/PublicKeyCredentialUserEntity.cs:11` … |
| required members: `RequiredMemberAttribute`, `CompilerFeatureRequiredAttribute` | 26 | both | 22 files, e.g. `Src/Fido2.Models/CredentialCreateOptions.cs:9`, `Src/Fido2/AppAttest/AppAttestKey.cs:11` … |
| `ArgumentNullException.ThrowIfNull` | 15 | both | `Src/Fido2.Models/Metadata/MetadataBLOBPayloadEntry.cs:140`, `Src/Fido2.Models/Objects/PublicKeyCredentialDescriptor.cs:20`, `Src/Fido2/AppAttest/AppAttest.cs:40`, `:59`, `:60`, `:61`, `:141`, `:142`, `:143`, `Src/Fido2/AttestationFormat/Compound.cs:55`, `Src/Fido2/Metadata/ConvenienceMetadataService.cs:63`, `Src/Fido2/Metadata/FileSystemDisplayMetadataRepository.cs:38`, `Src/Fido2/Objects/AttestedCredentialData.cs:27`, `:28`, `Src/Fido2/Objects/Extensions.cs:29` |
| `SHA1/SHA256/SHA384/SHA512.HashData` | 15 | both | `Src/Fido2.Models/Metadata/MetadataBLOBPayloadEntry.cs:142`, `Src/Fido2/AppAttest/AppAttest.cs:44`, `:170`, `Src/Fido2/AttestationFormat/AndroidSafetyNet.cs:209`, `Src/Fido2/AttestationFormat/Apple.cs:107`, `Src/Fido2/AttestationFormat/AppleAppAttest.cs:106`, `:115`, `Src/Fido2/AuthenticatorAssertionResponse.cs:253`, `:254`, `Src/Fido2/AuthenticatorAttestationResponse.cs:136`, `:137`, `Src/Fido2/Extensions/CryptoUtils.cs:23`, `:24`, `:25`, `:26` |
| implicit `string` → `ReadOnlySpan<char>` (e.g. `Base64Url.DecodeFromChars(string)`) | 9 | both | `Src/Fido2.Models/Converters/Base64UrlListConverter.cs:31`, `Src/Fido2/AttestationFormat/AndroidSafetyNet.cs:96`, `Src/Fido2/AuthenticatorAssertionResponse.cs:180`, `Src/Fido2/AuthenticatorAttestationResponse.cs:120`, `Src/Fido2/Metadata/ConformanceMetadataRepository.cs:155`, `:281`, `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:248`, `:416`, `Src/Fido2/SecurePaymentConfirmation.cs:96` |
| `X509ChainPolicy.TrustMode` / `CustomTrustStore`, `X509ChainTrustMode` | 8 | both | `Src/Fido2/AttestationFormat/AndroidSafetyNet.cs:237`, `:238`, `Src/Fido2/AttestationFormat/Apple.cs:133`, `:134`, `Src/Fido2/AttestationFormat/AppleAppAttest.cs:76`, `:77`, `Src/Fido2/Extensions/CryptoUtils.cs:113`, `:114` |
| `Convert.ToHexString` / `Convert.FromHexString` | 7 | both | `Src/Fido2.Models/Metadata/MetadataBLOBPayloadEntry.cs:142`, `Src/Fido2/AttestationFormat/AndroidSafetyNet.cs:213`, `Src/Fido2/AttestationFormat/AppleAppAttest.cs:107`, `Src/Fido2/AttestationFormat/Tpm.cs:18`, `:569`, `:573`, `Src/Fido2/Objects/AttestedCredentialData.cs:56` |
| LINQ over `X509ExtensionCollection` (not `IEnumerable<X509Extension>` downlevel) | 7 | both | `Src/Fido2/AttestationFormat/Apple.cs:48`, `Src/Fido2/AttestationFormat/AppleAppAttest.cs:33`, `Src/Fido2/AttestationFormat/AttestationVerifier.cs:53`, `:65`, `:105`, `:141`, `:166` |
| nullable-flow attributes `NotNullWhen` / `MaybeNullWhen` / `MemberNotNullWhen` (only internal copies in dependencies) | 7 | both | `Src/Fido2/AttestationFormat/VerifyAttestationRequest.cs:41`, `:69`, `Src/Fido2/Cbor/CborMap.cs:136`, `Src/Fido2/Extensions/CryptoUtils.cs:286`, `Src/Fido2/Extensions/JsonElementExtensions.cs:24`, `Src/Fido2/Objects/AuthenticatorData.cs:83`, `:90` |
| `SHA1/SHA256/SHA384/SHA512.HashSizeInBytes` (constants) | 7 | both | `Src/Fido2/AttestationFormat/Apple.cs:106`, `Src/Fido2/AttestationFormat/Tpm.cs:632`, `:633`, `:634`, `:635`, `Src/Fido2/Objects/AuthenticatorData.cs:22`, `:134` |
| `HttpClient`/`HttpContent` overloads with `CancellationToken` | 6 | both | `Src/Fido2/Metadata/ConformanceMetadataRepository.cs:137`, `:142`, `Src/Fido2/Metadata/ConvenienceMetadataService.cs:141`, `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:191`, `:475`, `:520` |
| `X509ChainPolicy.DisableCertificateDownloads` | 6 | both | `Src/Fido2/AttestationFormat/AndroidSafetyNet.cs:241`, `Src/Fido2/AttestationFormat/Apple.cs:137`, `Src/Fido2/AttestationFormat/AppleAppAttest.cs:80`, `Src/Fido2/Extensions/CryptoUtils.cs:134`, `Src/Fido2/Metadata/ConformanceMetadataRepository.cs:196`, `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:320` |
| `System.Collections.Frozen` (`FrozenDictionary`) | 5 | both | `Src/Fido2.Models/Converters/EnumNameMapper.cs:1`, `:12`, `:13`, `:15`, `:43` |
| `IReadOnlySet<T>` (public API) | 5 | both | `Src/Fido2.Models/Fido2Configuration.cs:11`, `:12`, `:78`, `:97`, `Src/Fido2.Models/Objects/SecurePaymentConfirmationExpectations.cs:48` (and the protected parameter at `Src/Fido2/AuthenticatorResponse.cs:100`) |
| `ArrayBufferWriter<T>` (only an internal copy in System.Text.Json) | 4 | both | `Src/Fido2/Objects/AttestedCredentialData.cs:61`, `:65`, `Src/Fido2/Objects/AuthenticatorData.cs:100`, `:116` |
| `DSASignatureFormat` | 4 | both | `Src/Fido2/AttestationFormat/AndroidKey.cs:189`, `Src/Fido2/AttestationFormat/FidoU2f.cs:92`, `Src/Fido2/Extensions/CertificateRevocationList.cs:199`, `Src/Fido2/Objects/CredentialPublicKey.cs:145` |
| `DynamicallyAccessedMembers` (only internal copies in dependencies) | 4 | both | `Src/Fido2.Models/Converters/EnumNameMapper.cs:9`, `Src/Fido2.Models/Converters/FidoEnumConverter.cs:7`, `Src/Fido2/Extensions/EnumExtensions.cs:15`, `:36` |
| `KeyValuePair<TKey,TValue>` deconstruction | 4 | both | `Src/Fido2/Cbor/CborMap.cs:127`, `Src/Fido2/ClientExtensionValidation.cs:83`, `Src/Fido2/Metadata/AuthenticatorDisplayInfo.cs:85`, `Src/Fido2/Metadata/FileSystemDisplayMetadataRepository.cs:70` |
| `ReadOnlySpan<byte>` overloads (`X509Certificate2`/`X500DistinguishedName` constructors, `RSA.VerifyData`) | 4 | both | `Src/Fido2/Extensions/CertificateRevocationList.cs:139`, `:209`, `Src/Fido2/Extensions/X509CertificateHelper.cs:43`, `Src/Fido2/Objects/CredentialPublicKey.cs:148` |
| `new Guid(ReadOnlySpan<byte>, bigEndian: true)` | 4 | both | `Src/Fido2/AttestationFormat/Packed.cs:116`, `Src/Fido2/AttestationFormat/Tpm.cs:267`, `:269`, `Src/Fido2/Objects/AttestedCredentialData.cs:102` |
| `ArgumentException.ThrowIfNullOrWhiteSpace` | 3 | both | `Src/Fido2/AppAttest/AppAttest.cs:41`, `Src/Fido2/Metadata/ConformanceMetadataRepository.cs:147`, `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:240` |
| `await using` on `FileStream` | 2 | both | `Src/Fido2/Metadata/FileSystemDisplayMetadataRepository.cs:64`, `Src/Fido2/Metadata/FileSystemMetadataRepository.cs:66` |
| `System.HashCode` | 2 | both | `Src/Fido2.Models/Metadata/RgbPaletteEntry.cs:63`, `Src/Fido2.Models/Metadata/UafVersion.cs:45` |
| `HttpClient.Send` / `HttpContent.ReadAsStream` (synchronous) | 2 | both | `Src/Fido2/Extensions/CryptoUtils.cs:247`, `:254` |
| `MemoryExtensions.Trim/TrimStart` on `ReadOnlySpan<byte>` | 2 | both | `Src/Fido2/AttestationFormat/Tpm.cs:339`, `Src/Fido2/Metadata/ConvenienceMetadataService.cs:190` |
| `new HashSet<T>(int capacity)` | 2 | netstandard2.0 only | `Src/Fido2.Models/Fido2Configuration.cs:82`, `:103` |
| `Base64.IsValid` | 1 | both | `Src/Fido2.Models/Converters/Base64UrlConverter.cs:43` |
| `DateTimeOffset.UnixEpoch` | 1 | both | `Src/Fido2/AttestationFormat/AndroidSafetyNet.cs:178` |
| `Dictionary<TKey,TValue>.TryAdd` | 1 | both | `Src/Fido2/Metadata/FileSystemMetadataRepository.cs:94` |
| `Enum.IsDefined<TEnum>(TEnum)` | 1 | both | `Src/Fido2.Models/Converters/FidoEnumConverter.cs:25` |
| `Guid.TryWriteBytes` | 1 | both | `Src/Fido2/Extensions/IBufferWriterExtensions.cs:31` |
| `HttpStatusCode.TooManyRequests` | 1 | both | `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:202` |
| `Enumerable.ToHashSet` | 1 | netstandard2.0 only | `Src/Fido2/AuthenticatorAssertionResponse.cs:140` |
| `MediaTypeNames.Application.Json` | 1 | both | `Src/Fido2/Metadata/ConformanceMetadataRepository.cs:72` |
| `MemoryExtensions.AsSpan<T>(T[], Range)` | 1 | both | `Src/Fido2.Models/Converters/Base64UrlConverter.cs:92` |
| `OperatingSystem.IsMacOS` | 1 | both | `Src/Fido2/Objects/CredentialPublicKey.cs:260` |
| `RSA.Create(RSAParameters)` (binds to `RSA.Create(string)`) | 1 | netstandard2.0 only | `Src/Fido2/Objects/CredentialPublicKey.cs:179` |
| `Random.Shared` | 1 | both | `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:229` |
| `RandomNumberGenerator.GetBytes(int)` | 1 | both | `Src/Fido2/Fido2.cs:231` |
| `ReadOnlySpan<char>.EnumerateLines` | 1 | both | `Src/Fido2/AttestationFormat/Packed.cs:24` |
| `Task<TResult>.WaitAsync(CancellationToken)` | 1 | both | `Src/Fido2/Metadata/FileSystemDisplayMetadataRepository.cs:48` |
| `X509Certificate2.RawDataMemory` | 1 | both | `Src/Fido2/Extensions/CryptoUtils.cs:272` |
| `X509Certificate2.SerialNumberBytes` + `BigInteger(span, isUnsigned, isBigEndian)` | 1 | both | `Src/Fido2/Extensions/CertificateRevocationList.cs:241` |
| `X509Certificate2Collection.ImportFromPem` | 1 | both | `Src/Fido2/Metadata/Fido2MetadataServiceRepository.cs:481` |
| `[assembly: ExcludeFromCodeCoverage]` (not valid on assemblies before .NET 5) | 1 | both | `Src/Fido2.Development/AssemblyInfo.cs:3` |
| range on an array (`a[x..y]`, `RuntimeHelpers.GetSubArray`) | 1 | both | `Src/Fido2.Models/Converters/Base64UrlConverter.cs:53` |
| `string.Concat(ReadOnlySpan<char>, ReadOnlySpan<char>)` | 1 | both | `Src/Fido2/CeremonyLog.cs:79` |

Not visible to the compiler, but found by the experiments:

- `ExportParameters().Curve.Oid.Value` is `null` on .NET Framework (8.2).
- `RSA.Create()` returns `RSACryptoServiceProvider` (8.3).
- The managed chain engine downloads AIA URLs (8.6).
- System.Memory's Base64 decoder does not skip whitespace (9.1).
- `SHA256.Create()` returns `SHA256Managed` (8.1).

## Appendix B. Trial compile: Fido2.Tests on net472

Union of two trial-compile rounds of the unchanged test sources against trial builds of the libraries. The
second round used a stand-in for NSec and linked `Fido2.AspNet` sources, to get past the declaration errors
of the first. 435 sites in 30 groups.

| Missing API or dependency | Sites | Files |
|---|---:|---|
| `RandomNumberGenerator.GetBytes(int)` / `Fill(Span<byte>)` | 170 | `Attestation/Tpm.cs`, `AuthenticatorResponse.cs`, `Attestation/Packed.cs`, `Attestation/AndroidSafetyNet.cs` and 17 more |
| `SHA256.HashData` | 64 | `AuthenticatorResponse.cs`, `Fido2Tests.cs`, `AppAttestTests.cs`, `Attestation/Apple.cs` and 7 more |
| `File.ReadAllTextAsync` / `File.WriteAllTextAsync` | 44 | `Fido2Tests.cs`, `DisplayMetadataTests.cs` |
| `Stream.Write(ReadOnlySpan<byte>)` / `Write(byte[])` | 32 | `Extensions/PubAreaHelper.cs`, `Extensions/CertInfoHelper.cs` |
| `Convert.FromHexString` / `Convert.ToHexString` | 32 | `L3SpecTestVectorTests.cs`, `AuthenticatorResponse.cs`, `AppAttestTests.cs`, `Asn1Tests.cs` and 5 more |
| `OperatingSystem.IsMacOS` | 10 | `Attestation/Packed.cs`, `Fido2Tests.cs`, `Attestation/Tpm.cs`, `CredentialPublicKeyTests.cs` and 1 more |
| implicit `string` → `ReadOnlySpan<char>` | 10 | `ExistingU2fRegistrationDataTests.cs`, `Attestation/AndroidSafetyNet.cs`, `AuthenticatorResponse.cs` |
| `X509Certificate2.SerialNumberBytes` | 9 | `CryptoUtilsTests.cs` |
| overloads with an extra argument (`WriteAsync`, `ReadAsync`, `ReadLineAsync(CancellationToken)`, `GetCertHashString(HashAlgorithmName)`) | 9 | `CryptoUtilsTests.cs`, `AiaTrap.cs`, `Attestation/AndroidSafetyNet.cs` |
| `Fido2.AspNet` / `Microsoft.Extensions.Caching` types (`DistributedCacheMetadataService`, `IDistributedCache`, `IMemoryCache`, `ISystemClock`) | 8 | `MetadataServiceTests.cs`, `Fido2Tests.cs`, `Mds/MdsServiceTests.cs` |
| `CertificateRevocationListBuilder` | 7 | `Mds/Fido2MetadataServiceRepositoryTests.cs`, `Extensions/TestPki.cs` |
| `DSASignatureFormat` | 5 | `SecurePaymentConfirmationTests.cs`, `Mds/Fido2MetadataServiceRepositoryTests.cs`, `Extensions/TestPki.cs`, `AppAttestTests.cs` |
| Newtonsoft.Json (transitive only on .NET Core) | 4 | `Attestation/AndroidSafetyNet.cs`, `Converters/EnumSerializationTests.cs` |
| non-generic `TaskCompletionSource` | 4 | `DisplayMetadataTests.cs` |
| NSec.Cryptography (net8.0-only): `Key`, `SignatureAlgorithm.Ed25519`, `KeyBlobFormat` | 3 | `Fido2Tests.cs`, `AuthenticatorResponse.cs` |
| `X509AuthorityKeyIdentifierExtension` | 3 | `Extensions/TestPki.cs`, `AppAttestTests.cs` |
| `HttpStatusCode.TooManyRequests` | 3 | `Mds/Fido2MetadataServiceRepositoryTests.cs`, `MetadataServiceTests.cs`, `DisplayMetadataTests.cs` |
| `IReadOnlySet<T>` implemented by a test helper | 2 | `Fido2ConfigurationTests.cs` |
| `ConcurrentDictionary.Remove(key, out value)` / `GetValueOrDefault` | 2 | `CryptoUtilsTests.cs`, `TestMetadataService.cs` |
| `MemoryExtensions.Trim/TrimStart` on `ReadOnlySpan<byte>` | 2 | `Extensions/SignatureHelper.cs` |
| `ReadOnlySpan<byte>` overloads | 2 | `Asn1Tests.cs` |
| `X509ChainPolicy.TrustMode` / `CustomTrustStore` used in a test | 2 | `Attestation/Apple.cs` |
| `new Guid(ReadOnlySpan<byte>, bigEndian: true)` | 1 | `L3SpecTestVectorTests.cs` |
| `X509AuthorityInformationAccessExtension` | 1 | `AiaTrap.cs` |
| `X509Certificate2.ExportCertificatePem` | 1 | `Mds/Fido2MetadataServiceRepositoryTests.cs` |
| `Enumerable.Order` | 1 | `L3SpecTestVectorTests.cs` |
| `Assert.Equal` over `ReadOnlySpan<byte>` (xunit's span overloads are missing on net472) | 1 | `Attestation/Tpm.cs` |
| `Directory.CreateTempSubdirectory` | 1 | `MetadataServiceTests.cs` |
| `Random.Shared` | 1 | `CryptoUtilsTests.cs` |
| range on an array (`RuntimeHelpers.GetSubArray`) | 1 | `Attestation/Tpm.cs` |

The test packages (xunit 2.9.2, xunit.runner.visualstudio 2.8.2, Microsoft.NET.Test.Sdk 17.11.1, Moq 4.18.4,
coverlet.collector 6.0.2) were verified to restore and run under `dotnet test` on net472 on this machine.

## Appendix C. Changed files

Modified (32 files):

- **Build:** `Directory.Packages.props`, `Src/Fido2.Models/Fido2.Models.csproj`, `Src/Fido2/Fido2.csproj`,
  `Src/Fido2.Development/Fido2.Development.csproj`, `Tests/Fido2.Models.Tests/Fido2.Models.Tests.csproj`,
  `Tests/Fido2.Tests/Fido2.Tests.csproj`.
- **Fido2.Models (narrow `#if`):** `Converters/Base64UrlConverter.cs`, `Fido2Configuration.cs`,
  `Objects/SecurePaymentConfirmationExpectations.cs`.
- **Fido2 (narrow `#if`):**
  - keys and curves: `Objects/CredentialPublicKey.cs`, `Extensions/EcCurveExtensions.cs`,
    `AttestationFormat/FidoU2f.cs`;
  - certificate chains: `AttestationFormat/Apple.cs`, `AttestationFormat/AppleAppAttest.cs`,
    `AttestationFormat/AndroidSafetyNet.cs`, `Extensions/CryptoUtils.cs`,
    `Metadata/Fido2MetadataServiceRepository.cs` (also the 429 pattern), `Metadata/ConformanceMetadataRepository.cs`;
  - certificates and CRLs: `Extensions/X509CertificateHelper.cs`, `Extensions/CertificateRevocationList.cs`;
  - constants, GUIDs and the public API: `Objects/AuthenticatorData.cs`, `Objects/AttestedCredentialData.cs`,
    `AttestationFormat/Packed.cs`, `AttestationFormat/Tpm.cs`, `AuthenticatorResponse.cs`;
  - file I/O: `Metadata/FileSystemMetadataRepository.cs`, `Metadata/FileSystemDisplayMetadataRepository.cs`.
- **Tests (no assertion changed):** `Tests/Fido2.Tests/L3SpecTestVectorTests.cs`,
  `Tests/Fido2.Tests/Attestation/Apple.cs`, `Tests/Fido2.Tests/Fido2ConfigurationTests.cs`,
  `Tests/Fido2.Tests/Attestation/Tpm.cs`.
- **Documentation:** `Documentation/building-without-nsec.md`.

New (all compiled for the old targets only, or data and documentation):

- `Documentation/netframework-port.md` (this file).
- `Src/Polyfills/Polyfills.props`; `Src/Polyfills/Common/` — `ArrayBufferWriter.cs`, `Base64Polyfills.cs`,
  `CollectionPolyfills.cs`, `CryptographyPolyfills.cs`, `GuidPolyfills.cs`, `MediaTypeNamesPolyfills.cs`,
  `SystemPolyfills.cs`, `TaskPolyfills.cs`, `X509Polyfills.cs`; `Src/Polyfills/Fido2/` — `CngKeyPolyfills.cs`,
  `Ed25519PublicKey.cs`, `HttpPolyfills.cs`, `LegacyX509Chain.cs`, `PemCertificatePolyfills.cs`,
  `SignaturePolyfills.cs`, `X509ChainTrustMode.cs`.
- `Tests/Fido2.Tests/Net472/` — `BclShims.cs`, `NSecShim.cs`, `NetFrameworkPortTests.cs`, `Pki.cs`,
  `TestEnvironment.cs`.
- `Tests/Fido2.Tests/TestFiles/netframework/` — `ecdsa-der-vectors.tsv`, `ed25519-edge-vectors.tsv`,
  `pki-builders-net8.tsv`, `rsa-vectors.tsv`.

Added on 2026-12-09, outside the port itself: `DemoNetFramework/` (the ASP.NET MVC 5 demo and its end-to-end script
`EndToEnd/EndToEnd.cs`, section 18).

Fork only, not part of the port: `nuget.config` (package source mapping with the "RMS" feed, section 15). Local
only: `.claude/launch.json` (starts the demo on IIS Express for Claude Code's preview).

Not in the repository: `artifacts/Fido2.Models.4.0.0-beta3-netfx.1.nupkg` and
`artifacts/Fido2.4.0.0-beta3-netfx.1.nupkg` (the directory is git-ignored).
