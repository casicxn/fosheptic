using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace Fosheptic.Scanner;

internal static class FileTrust
{
    private static readonly Guid VerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    internal static (string Status, string? Signer) CheckDetailed(string path)
    {
        var status = Check(path);
        string? signer = null;
        if (status is "trusted-offline" or "digest-mismatch" or "untrusted-offline")
        {
            signer = TryReadSignerName(path);
            if (signer is null && status == "trusted-offline" && IsWindowsSystemDirectoryPath(path))
                signer = "Microsoft Windows (Catalog)";
        }
        return (status, signer);
    }

    internal static bool IsMicrosoftSigner(string? signer)
    {
        if (string.IsNullOrWhiteSpace(signer)) return false;
        var s = signer.Trim();
        return s.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("Microsoft Windows", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("Microsoft Code Signing", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("Microsoft Edge", StringComparison.OrdinalIgnoreCase) ||
               s.StartsWith("Microsoft 365", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly string[] TrustedThirdPartySignerTokens =
    [
        "Google", "Valve", "Discord", "NVIDIA", "Advanced Micro Devices", "AMD Inc",
        "Intel", "Mozilla", "Adobe", "JetBrains", "GitHub", "Cloudflare",
        "Epic Games", "Riot Games", "Logitech", "Razer", "Corsair",
        "ASUSTeK", "ASUS", "Micro-Star", "Giga-Byte", "Gigabyte", "Realtek",
        "SteelSeries", "Oracle", "Python Software Foundation", "OpenJS", "Node.js",
        "7-Zip", "Igor Pavlov", "OBS Project", "OBS Studio", "Hugh Bailey",
        "Spotify", "Windhawk", "Ramen Software", "Electronic Arts", "Ubisoft",
        "Rockstar Games", "Elgato", "Overwolf", "Brave Software", "Opera Software",
        "Vivaldi", "Zoom Video", "Slack Technologies", "Docker", "VMware",
        "Canonical", "Lenovo", "Dell", "HP Inc", "Hewlett", "BattlEye",
        "EasyAntiCheat", "Kamu"
    ];

    internal static bool IsTrustedThirdPartySigner(string? signer)
    {
        if (string.IsNullOrWhiteSpace(signer)) return false;
        if (IsMicrosoftSigner(signer)) return true;

        var s = signer.Trim();
        if (s.Equals("AMD", StringComparison.OrdinalIgnoreCase) ||
            s.StartsWith("AMD ", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("MSI", StringComparison.OrdinalIgnoreCase) ||
            s.StartsWith("MSI ", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("OBS", StringComparison.OrdinalIgnoreCase) ||
            s.StartsWith("OBS ", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var token in TrustedThirdPartySignerTokens)
        {
            if (s.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    internal static bool IsStandardSoftwareDirectoryPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (IsWindowsSystemDirectoryPath(path)) return true;

        var norm = path.Trim().ToLowerInvariant().Replace('/', '\\');
        if (norm.StartsWith(@"\??\", StringComparison.Ordinal))
            norm = norm[4..];

        if (norm.Contains(@"\programdata\temp\", StringComparison.Ordinal))
            return false;

        return norm.Contains(@"\program files\", StringComparison.Ordinal) ||
               norm.Contains(@"\program files (x86)\", StringComparison.Ordinal) ||
               norm.Contains(@"\appdata\local\programs\", StringComparison.Ordinal) ||
               norm.Contains(@"\appdata\roaming\code\", StringComparison.Ordinal) ||
               norm.Contains(@"\programdata\", StringComparison.Ordinal) ||
               norm.Contains(@"\steamlibrary\", StringComparison.Ordinal) ||
               norm.Contains(@"\steam\steamapps\", StringComparison.Ordinal) ||
               norm.Contains(@"\epic games\", StringComparison.Ordinal) ||
               norm.Contains(@"\riot games\", StringComparison.Ordinal) ||
               norm.Contains(@"\jetbrains\", StringComparison.Ordinal) ||
               norm.Contains(@"\windhawk\", StringComparison.Ordinal) ||
               norm.Contains(@"\scoop\", StringComparison.Ordinal) ||
               norm.Contains(@"\chocolatey\", StringComparison.Ordinal) ||
               norm.Contains(@"\.dotnet\", StringComparison.Ordinal) ||
               norm.Contains(@"\dotnet\", StringComparison.Ordinal) ||
               norm.Contains(@"\.cargo\", StringComparison.Ordinal) ||
               norm.Contains(@"\.rustup\", StringComparison.Ordinal) ||
               norm.Contains(@"\nodejs\", StringComparison.Ordinal) ||
               norm.Contains(@"\python\", StringComparison.Ordinal) ||
               norm.Contains(@"\python3", StringComparison.Ordinal);
    }

    internal static bool IsHighRiskStagingPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (IsStandardSoftwareDirectoryPath(path)) return false;

        var norm = path.Trim().ToLowerInvariant().Replace('/', '\\');
        if (norm.StartsWith(@"\??\", StringComparison.Ordinal))
            norm = norm[4..];

        return norm.Contains(@"\temp\", StringComparison.Ordinal) ||
               norm.Contains(@"\tmp\", StringComparison.Ordinal) ||
               norm.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) ||
               norm.Contains(@"\appdata\roaming\temp\", StringComparison.Ordinal) ||
               norm.Contains(@"\downloads\", StringComparison.Ordinal) ||
               norm.Contains(@"\users\public\", StringComparison.Ordinal) ||
               norm.Contains(@"\$recycle.bin\", StringComparison.Ordinal);
    }

    internal static bool IsWindowsSystemDirectoryPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var norm = path.Trim().ToLowerInvariant().Replace('/', '\\');
        return norm.Contains(@"\windows\system32\", StringComparison.Ordinal) ||
               norm.Contains(@"\windows\syswow64\", StringComparison.Ordinal) ||
               norm.Contains(@"\windows\winsxs\", StringComparison.Ordinal) ||
               norm.Contains(@"\windows\servicing\", StringComparison.Ordinal) ||
               norm.Contains(@"\windows\microsoft.net\", StringComparison.Ordinal) ||
               norm.Contains(@"\windows\systemapps\", StringComparison.Ordinal) ||
               norm.Contains(@"\windows\immersivecontrolpanel\", StringComparison.Ordinal) ||
               norm.Contains(@"\program files\windows defender\", StringComparison.Ordinal) ||
               norm.Contains(@"\windowsapps\microsoft.", StringComparison.Ordinal) ||
               norm.Contains(@"\windowsapps\microsoftwindows.", StringComparison.Ordinal) ||
               norm.EndsWith(@"\windows\explorer.exe", StringComparison.Ordinal);
    }

    private static string? TryReadSignerName(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile directly parses embedded Authenticode PE certificates
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            var subject = cert.Subject;
            if (string.IsNullOrWhiteSpace(subject)) return null;
            var clean = subject;
            var cnIdx = subject.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
            if (cnIdx >= 0)
            {
                var rest = subject[(cnIdx + 3)..];
                if (rest.StartsWith('"'))
                {
                    var endQuote = rest.IndexOf('"', 1);
                    clean = endQuote > 1 ? rest[1..endQuote] : rest.Trim('"');
                }
                else
                {
                    var comma = rest.IndexOf(',');
                    clean = comma > 0 ? rest[..comma] : rest;
                }
            }
            var sanitized = new string(clean.Where(c => !char.IsControl(c)).ToArray()).Trim();
            if (sanitized.Length == 0) return null;
            return sanitized.Length <= 80 ? sanitized : sanitized[..80];
        }
        catch (Exception)
        {
            return null;
        }
    }

    internal static string Check(string path)
    {
        var file = new TrustFile { Size = (uint)Marshal.SizeOf<TrustFile>(), Path = path };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<TrustFile>());
        Marshal.StructureToPtr(file, pointer, false);
        var data = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2, UnionChoice = 1,
            UnionPtr = pointer, StateAction = 1, Flags = 0x1000
        };
        var action = VerifyV2;
        uint embeddedCode;
        try
        {
            var result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            embeddedCode = unchecked((uint)result);
        }
        finally
        {
            if (data.State != IntPtr.Zero)
            {
                data.StateAction = 2;
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            }
            Marshal.DestroyStructure<TrustFile>(pointer);
            Marshal.FreeHGlobal(pointer);
        }

        if (embeddedCode == 0x800B0100) // TRUST_E_NOSIGNATURE: check Windows security catalogs (System32 DLLs)
        {
            var catalogStatus = CheckCatalog(path);
            if (catalogStatus is not null)
                return catalogStatus;
        }

        return Status(embeddedCode);
    }

    private static string? CheckCatalog(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !OperatingSystem.IsWindows())
            return null;

        IntPtr hCatAdmin = IntPtr.Zero;
        if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
        {
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, null, IntPtr.Zero, 0))
                return null;
        }

        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hFile = fs.SafeFileHandle.DangerousGetHandle();
            uint hashSize = 0;
            CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashSize, null, 0);
            if (hashSize == 0 || hashSize > 256) return null;

            var hash = new byte[hashSize];
            if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashSize, hash, 0))
                return null;

            var hexTag = Convert.ToHexString(hash);
            var hashPtr = Marshal.AllocHGlobal((int)hashSize);
            try
            {
                Marshal.Copy(hash, 0, hashPtr, (int)hashSize);
                IntPtr prevCat = IntPtr.Zero;
                try
                {
                    while (true)
                    {
                        var hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref prevCat);
                        if (hCatInfo == IntPtr.Zero)
                        {
                            // CryptCATAdminEnumCatalogFromHash frees any incoming prevCat even when returning NULL.
                            prevCat = IntPtr.Zero;
                            break;
                        }

                        prevCat = hCatInfo; // Windows frees previous context on next iteration
                        var catInfo = new CatalogInfo { cbStruct = (uint)Marshal.SizeOf<CatalogInfo>(), wszCatalogFile = "" };
                        if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) || string.IsNullOrEmpty(catInfo.wszCatalogFile))
                            continue;

                        var catTrust = new TrustCatalogInfo
                        {
                            cbStruct = (uint)Marshal.SizeOf<TrustCatalogInfo>(),
                            dwCatalogVersion = 0,
                            pcwszCatalogFilePath = catInfo.wszCatalogFile,
                            pcwszMemberTag = hexTag,
                            pcwszMemberFilePath = path,
                            hMemberFile = hFile,
                            pbCalculatedFileHash = hashPtr,
                            cbCalculatedFileHash = hashSize,
                            pcCatalogContext = IntPtr.Zero,
                            hCatAdmin = hCatAdmin
                        };

                        var catPtr = Marshal.AllocHGlobal(Marshal.SizeOf<TrustCatalogInfo>());
                        Marshal.StructureToPtr(catTrust, catPtr, false);
                        var data = new TrustData
                        {
                            Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2, UnionChoice = 2,
                            UnionPtr = catPtr, StateAction = 1, Flags = 0x1000
                        };
                        var action = VerifyV2;
                        uint resultCode;
                        try
                        {
                            resultCode = unchecked((uint)WinVerifyTrust(new IntPtr(-1), ref action, ref data));
                        }
                        finally
                        {
                            if (data.State != IntPtr.Zero)
                            {
                                data.StateAction = 2;
                                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                            }
                            Marshal.DestroyStructure<TrustCatalogInfo>(catPtr);
                            Marshal.FreeHGlobal(catPtr);
                        }

                        if (resultCode == 0)
                            return "trusted-offline";
                        if (resultCode != 0x800B0100)
                            return Status(resultCode);
                    }
                }
                finally
                {
                    if (prevCat != IntPtr.Zero)
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, prevCat, 0);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(hashPtr);
            }

            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
        finally
        {
            if (hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    internal static string Status(uint result) => result switch
    {
        0 => "trusted-offline",
        0x800B0100 => "unsigned",
        0x80096010 => "digest-mismatch", // TRUST_E_BAD_DIGEST, not a generic trust-chain failure.
        0x800B0001 or 0x800B0003 => "unavailable",
        _ => "untrusted-offline"
    };

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin, IntPtr pgSubsystem,
        [MarshalAs(UnmanagedType.LPWStr)] string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo, ref CatalogInfo psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TrustFile
    {
        internal uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] internal string Path;
        internal IntPtr Handle;
        internal IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TrustCatalogInfo
    {
        internal uint cbStruct;
        internal uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] internal string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] internal string? pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] internal string pcwszMemberFilePath;
        internal IntPtr hMemberFile;
        internal IntPtr pbCalculatedFileHash;
        internal uint cbCalculatedFileHash;
        internal IntPtr pcCatalogContext;
        internal IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        internal uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        internal uint Size;
        internal IntPtr PolicyData;
        internal IntPtr ClientData;
        internal uint UiChoice;
        internal uint RevocationChecks;
        internal uint UnionChoice;
        internal IntPtr UnionPtr;
        internal uint StateAction;
        internal IntPtr State;
        internal IntPtr Url;
        internal uint Flags;
        internal uint UiContext;
        internal IntPtr SignatureSettings;
    }
}
