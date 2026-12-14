using System;
using System.Runtime.InteropServices;

namespace DotNet.NemesIIS.Hot.Fix.Core
{
    /// <summary>
    /// Authenticode 数字签名校验（WinVerifyTrust，零第三方依赖）。
    /// 确认下载/导入的补丁包签名有效且由微软签署，防止被篡改或替换为恶意文件。
    /// </summary>
    public sealed class SignatureVerifier
    {
        private const int ERROR_SUCCESS = 0;
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_IGNORE = 4;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_USE_IE4_TRUST_FLAG = 0x00000004;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPCallbackData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFileInfo;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

        /// <summary>
        /// 校验文件签名。返回 SignatureResult：
        ///  - Valid: 签名链有效且未被篡改；
        ///  - SignedByMicrosoft: 签名者名称包含 Microsoft（尽力而为，取不到则 false）。
        /// 注：某些 KB 的 .msu 签名者是 "Microsoft Corporation" / "Microsoft Windows"。
        /// </summary>
        public SignatureResult Verify(string filePath)
        {
            var result = new SignatureResult();
            if (string.IsNullOrEmpty(filePath) || !System.IO.File.Exists(filePath))
            {
                result.Valid = false;
                result.Message = L.Get("sig.notFound");
                return result;
            }

            IntPtr pathPtr = Marshal.StringToHGlobalUni(filePath);
            IntPtr fileInfoPtr = IntPtr.Zero;
            try
            {
                var fileInfo = new WINTRUST_FILE_INFO();
                fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                fileInfo.pcwszFilePath = pathPtr;
                fileInfo.hFile = IntPtr.Zero;
                fileInfo.pgKnownSubject = IntPtr.Zero;

                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                var data = new WINTRUST_DATA();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                data.pPolicyCallbackData = IntPtr.Zero;
                data.pSIPCallbackData = IntPtr.Zero;
                data.dwUIChoice = WTD_UI_NONE;
                data.fdwRevocationChecks = WTD_REVOKE_IGNORE;
                data.dwUnionChoice = WTD_CHOICE_FILE;
                data.pFileInfo = fileInfoPtr;
                data.dwStateAction = WTD_STATEACTION_VERIFY;
                data.hWVTStateData = IntPtr.Zero;
                data.pwszURLReference = IntPtr.Zero;
                data.dwProvFlags = WTD_USE_IE4_TRUST_FLAG;
                data.dwUIContext = 0;

                Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                int code = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

                // 关闭验证状态，释放内部资源
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);

                result.Valid = (code == ERROR_SUCCESS);
                result.Message = result.Valid
                    ? L.Get("sig.valid")
                    : L.Get("sig.invalid") + code + L.Get("sig.invalidTail");

                // 尽力获取签名者名称
                string signer;
                if (TryGetSignerName(filePath, out signer) && !string.IsNullOrEmpty(signer))
                {
                    result.SignerName = signer;
                    result.SignedByMicrosoft = signer.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!result.SignedByMicrosoft)
                    {
                        result.Valid = false;
                        result.Message += L.Get("sig.notMicrosoft") + signer + L.Get("sig.notMicrosoftTail");
                    }
                }
                else
                {
                    result.SignerName = null;
                    result.SignedByMicrosoft = false;
                    // 签名链有效但取不到名称：保守起见给出警告，由 UI 决定是否放行
                    result.Message += L.Get("sig.noName");
                }
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
                if (pathPtr != IntPtr.Zero) Marshal.FreeHGlobal(pathPtr);
            }
            return result;
        }

        /// <summary>
        /// 通过 CryptQueryObject 提取签名者名称（CN）。接口签名精确匹配 Win32。
        /// </summary>
        private static bool TryGetSignerName(string filePath, out string signerName)
        {
            signerName = null;
            IntPtr hCertStore = IntPtr.Zero;
            IntPtr hMsg = IntPtr.Zero;
            IntPtr pCertContext = IntPtr.Zero;
            try
            {
                if (!NativeMethods.CryptQueryObject(
                        NativeMethods.CERT_QUERY_OBJECT_FILE,
                        filePath,
                        NativeMethods.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                        NativeMethods.CERT_QUERY_FORMAT_FLAG_BINARY,
                        0,
                        out int encodingType,
                        out int contentType,
                        out int formatType,
                        out hCertStore,
                        out hMsg,
                        out IntPtr context))
                    return false;

                int cbData = 0;
                if (!NativeMethods.CryptMsgGetParam(hMsg, NativeMethods.CMSG_SIGNER_INFO_PARAM, 0, IntPtr.Zero, ref cbData))
                    return false;

                IntPtr pSignerInfo = Marshal.AllocHGlobal(cbData);
                try
                {
                    if (!NativeMethods.CryptMsgGetParam(hMsg, NativeMethods.CMSG_SIGNER_INFO_PARAM, 0, pSignerInfo, ref cbData))
                        return false;

                    var si = (NativeMethods.CMSG_SIGNER_INFO)Marshal.PtrToStructure(pSignerInfo, typeof(NativeMethods.CMSG_SIGNER_INFO));

                    // CERT_FIND_ISSUER_AND_SERIAL 需要一个 CERT_INFO，仅使用其 Issuer 与 SerialNumber 字段。
                    var certInfo = new NativeMethods.CERT_INFO();
                    certInfo.SerialNumber = si.SerialNumber;
                    certInfo.Issuer = si.Issuer;

                    pCertContext = NativeMethods.CertFindCertificateInStore(
                        hCertStore,
                        NativeMethods.X509_ASN_ENCODING | NativeMethods.PKCS_7_ASN_ENCODING,
                        0,
                        NativeMethods.CERT_FIND_ISSUER_AND_SERIAL,
                        ref certInfo,
                        IntPtr.Zero);
                    if (pCertContext == IntPtr.Zero) return false;

                    var sb = new System.Text.StringBuilder(512);
                    int len = NativeMethods.CertGetNameString(
                        pCertContext,
                        NativeMethods.CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        IntPtr.Zero,
                        sb,
                        sb.Capacity);
                    if (len > 1)
                    {
                        signerName = sb.ToString();
                        return true;
                    }
                    return false;
                }
                finally
                {
                    Marshal.FreeHGlobal(pSignerInfo);
                }
            }
            catch (Exception) { return false; }
            finally
            {
                if (pCertContext != IntPtr.Zero) NativeMethods.CertFreeCertificateContext(pCertContext);
                if (hMsg != IntPtr.Zero) NativeMethods.CryptMsgClose(hMsg);
                if (hCertStore != IntPtr.Zero) NativeMethods.CertCloseStore(hCertStore, 0);
            }
        }

        private static class NativeMethods
        {
            internal const int CERT_QUERY_OBJECT_FILE = 0x00000001;
            internal const int CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 0x00000400;
            internal const int CERT_QUERY_FORMAT_FLAG_BINARY = 0x00000002;
            internal const int CMSG_SIGNER_INFO_PARAM = 6;
            internal const uint X509_ASN_ENCODING = 0x00000001;
            internal const uint PKCS_7_ASN_ENCODING = 0x00010000;
            internal const int CERT_FIND_ISSUER_AND_SERIAL = 9;
            internal const int CERT_NAME_SIMPLE_DISPLAY_TYPE = 4;

            [StructLayout(LayoutKind.Sequential)]
            internal struct CRYPT_BLOB
            {
                public int cbData;
                public IntPtr pbData;
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
            internal struct CRYPT_ALGORITHM_IDENTIFIER
            {
                public IntPtr pszObjId;
                public CRYPT_BLOB Parameters;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct CERT_PUBLIC_KEY_INFO
            {
                public CRYPT_ALGORITHM_IDENTIFIER Algorithm;
                public CRYPT_BLOB PublicKey;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct CERT_INFO
            {
                public int dwVersion;
                public CRYPT_BLOB SerialNumber;
                public CRYPT_ALGORITHM_IDENTIFIER SignatureAlgorithm;
                public CRYPT_BLOB Issuer;
                public long NotBefore;
                public long NotAfter;
                public CRYPT_BLOB Subject;
                public CERT_PUBLIC_KEY_INFO SubjectPublicKeyInfo;
                public CRYPT_BLOB IssuerUniqueId;
                public CRYPT_BLOB SubjectUniqueId;
                public int cExtension;
                public IntPtr rgExtension;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct CMSG_SIGNER_INFO
            {
                public int dwVersion;
                public CRYPT_BLOB Issuer;
                public CRYPT_BLOB SerialNumber;
                public CRYPT_ALGORITHM_IDENTIFIER HashAlgorithm;
                public CRYPT_ALGORITHM_IDENTIFIER HashEncryptionAlgorithm;
                public CRYPT_BLOB EncryptedHash;
                public IntPtr AuthAttrs;
                public IntPtr UnauthAttrs;
            }

            [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            internal static extern bool CryptQueryObject(
                int dwObjectType,
                string pvObject,
                int dwExpectedContentTypeFlags,
                int dwExpectedFormatTypeFlags,
                int dwFlags,
                out int pdwMsgAndCertEncodingType,
                out int pdwContentType,
                out int pdwFormatType,
                out IntPtr phCertStore,
                out IntPtr phMsg,
                out IntPtr ppvContext);

            [DllImport("crypt32.dll", SetLastError = true)]
            internal static extern bool CryptMsgGetParam(
                IntPtr hCryptMsg, int dwParamType, int dwIndex, IntPtr pvData, ref int pcbData);

            [DllImport("crypt32.dll", SetLastError = true)]
            internal static extern IntPtr CertFindCertificateInStore(
                IntPtr hCertStore, uint dwCertEncodingType, int dwFindFlags, int dwFindType,
                ref CERT_INFO pvFindPara, IntPtr pPrevCertContext);

            [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            internal static extern int CertGetNameString(
                IntPtr pCertContext, int dwType, int dwFlags, IntPtr pvTypePara,
                System.Text.StringBuilder pszNameString, int cchNameString);

            [DllImport("crypt32.dll", SetLastError = true)]
            internal static extern bool CertFreeCertificateContext(IntPtr pCertContext);

            [DllImport("crypt32.dll", SetLastError = true)]
            internal static extern bool CryptMsgClose(IntPtr hCryptMsg);

            [DllImport("crypt32.dll", SetLastError = true)]
            internal static extern bool CertCloseStore(IntPtr hCertStore, int dwFlags);
        }
    }
}
