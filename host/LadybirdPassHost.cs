using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace LadybirdPassHost
{
    public class Credential
    {
        public string id { get; set; }
        public string name { get; set; }
        public string origin { get; set; }
        public string url { get; set; }
        public string host { get; set; }
        public string username { get; set; }
        public string password { get; set; }
        public string note { get; set; }
        public long createdAt { get; set; }
        public long updatedAt { get; set; }
        public long lastUsedAt { get; set; }
        public int useCount { get; set; }
    }

    public class VaultData
    {
        public int version { get; set; }
        public List<Credential> credentials { get; set; }
        public List<string> neverSave { get; set; }

        public VaultData()
        {
            version = 1;
            credentials = new List<Credential>();
            neverSave = new List<string>();
        }
    }

    internal static class PublicSuffixList
    {
        private static readonly object Sync = new object();
        private static HashSet<string> _exact;
        private static HashSet<string> _wild;
        private static HashSet<string> _exc;

        private static void EnsureLoaded()
        {
            if (_exact != null) return;
            lock (Sync)
            {
                if (_exact != null) return;
                var exact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var wild = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var exc = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                using (Stream s = typeof(PublicSuffixList).Assembly.GetManifestResourceStream("LadybirdPassHost.PublicSuffixList.dat"))
                {
                    if (s != null)
                    {
                        using (var r = new StreamReader(s, Encoding.UTF8))
                        {
                            string line;
                            while ((line = r.ReadLine()) != null)
                            {
                                line = line.Trim();
                                if (line.Length == 0 || line.StartsWith("//")) continue;
                                if (line[0] == '!') exc.Add(line.Substring(1));
                                else if (line.StartsWith("*.", StringComparison.Ordinal)) wild.Add(line.Substring(2));
                                else exact.Add(line);
                            }
                        }
                    }
                }
                _exc = exc;
                _wild = wild;
                _exact = exact;
            }
        }

        // Returns the eTLD+1 ("registrable domain") of a host, or "" when the host is itself a public suffix
        // or an IP / localhost. Uses the Mozilla Public Suffix List (ICANN + private sections, punycode).
        public static string GetRegistrableDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return "";
            string h = host.ToLowerInvariant().Trim().TrimEnd('.');
            System.Net.IPAddress ip;
            if (h == "localhost" || System.Net.IPAddress.TryParse(h, out ip)) return h;
            string[] labels = h.Split('.');
            int n = labels.Length;
            if (n <= 1) return h;
            EnsureLoaded();
            for (int i = 0; i < n; i++)
            {
                if (_exc.Contains(string.Join(".", labels, i, n - i)))
                {
                    int exLen = n - i - 1;
                    return string.Join(".", labels, n - exLen - 1, exLen + 1);
                }
            }
            int suffixLen = 1; // default rule: the last label is a public suffix
            for (int i = 0; i < n; i++)
            {
                int len = n - i;
                if (_exact.Contains(string.Join(".", labels, i, len)) && len > suffixLen) suffixLen = len;
                if (len >= 2 && _wild.Contains(string.Join(".", labels, i + 1, len - 1)) && len > suffixLen) suffixLen = len;
            }
            if (suffixLen >= n) return "";
            return string.Join(".", labels, n - suffixLen - 1, suffixLen + 1);
        }
    }

    internal static class DomainHelper
    {
        public static bool TryParseUrl(string rawUrl, out string origin, out string host)
        {
            origin = "";
            host = "";
            if (string.IsNullOrWhiteSpace(rawUrl)) return false;
            string s = rawUrl.Trim();
            if (!s.Contains("://"))
            {
                if (s.StartsWith("android://", StringComparison.OrdinalIgnoreCase)) return false;
                s = "https://" + s;
            }
            Uri uri;
            if (!Uri.TryCreate(s, UriKind.Absolute, out uri)) return false;
            if (uri.Scheme != "http" && uri.Scheme != "https") return false;
            if (string.IsNullOrEmpty(uri.Host)) return false;
            host = uri.IdnHost.ToLowerInvariant();
            bool defaultPort = (uri.Scheme == "http" && uri.Port == 80) || (uri.Scheme == "https" && uri.Port == 443) || uri.Port <= 0;
            origin = defaultPort
                ? (uri.Scheme.ToLowerInvariant() + "://" + host)
                : (uri.Scheme.ToLowerInvariant() + "://" + host + ":" + uri.Port);
            return true;
        }

        public static string NormalizeHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return "";
            string h = host.ToLowerInvariant().Trim().TrimEnd('.');
            if (h.StartsWith("www.")) h = h.Substring(4);
            return h;
        }

        public static string GetRegistrableDomain(string host)
        {
            return PublicSuffixList.GetRegistrableDomain(host);
        }

        public static int MatchScore(string pageOrigin, string pageHost, string pageReg, Credential cred)
        {
            if (cred == null) return 0;
            string cOrigin = (cred.origin ?? "").ToLowerInvariant();
            string cHost = (cred.host ?? "").ToLowerInvariant();
            if (string.IsNullOrEmpty(cHost) && !string.IsNullOrEmpty(cred.url))
            {
                string o, h;
                if (TryParseUrl(cred.url, out o, out h)) { cOrigin = o; cHost = h; }
            }
            if (string.IsNullOrEmpty(cHost)) return 0;
            if (cOrigin == pageOrigin) return 100;
            if (cHost == pageHost) return 85;
            if (NormalizeHost(cHost) == NormalizeHost(pageHost)) return 75;
            string cReg = GetRegistrableDomain(cHost);
            if (!string.IsNullOrEmpty(pageReg) && !string.IsNullOrEmpty(cReg) && cReg == pageReg)
            {
                return 50;
            }
            return 0;
        }
    }

    internal sealed class EncryptedVault
    {
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("LBP1");
        private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("LadybirdPass.Vault.v1.DPAPI.Entropy");
        private readonly string _vaultPath;
        private readonly string _mutexName;
        private readonly JavaScriptSerializer _json;

        public EncryptedVault(string vaultPath)
        {
            _vaultPath = vaultPath;
            _mutexName = @"Local\LadybirdPassVaultLock_" + Math.Abs(vaultPath.ToLowerInvariant().GetHashCode());
            _json = new JavaScriptSerializer();
            _json.MaxJsonLength = int.MaxValue;
            _json.RecursionLimit = 100;
        }

        public string VaultPath { get { return _vaultPath; } }

        private T WithLock<T>(Func<T> action)
        {
            using (var mutex = new Mutex(false, _mutexName))
            {
                bool acquired = false;
                try
                {
                    acquired = mutex.WaitOne(TimeSpan.FromSeconds(15));
                    if (!acquired) throw new TimeoutException("Timed out waiting for vault lock.");
                    return action();
                }
                catch (AbandonedMutexException)
                {
                    acquired = true;
                    return action();
                }
                finally
                {
                    if (acquired) mutex.ReleaseMutex();
                }
            }
        }

        public VaultData Load()
        {
            return WithLock(() => LoadUnlocked());
        }

        public T Modify<T>(Func<VaultData, T> mutator)
        {
            return WithLock(() =>
            {
                VaultData data = LoadUnlocked();
                T result = mutator(data);
                SaveUnlocked(data);
                return result;
            });
        }

        private VaultData LoadUnlocked()
        {
            if (!File.Exists(_vaultPath))
            {
                return new VaultData();
            }
            byte[] raw = File.ReadAllBytes(_vaultPath);
            if (raw.Length < 4 + 4 + 16 + 32 + 16)
            {
                throw new InvalidDataException("Vault file is truncated or corrupt.");
            }
            for (int i = 0; i < 4; i++)
            {
                if (raw[i] != Magic[i]) throw new InvalidDataException("Invalid vault magic header.");
            }
            int keyBlobLen = BitConverter.ToInt32(raw, 4);
            if (keyBlobLen <= 0 || keyBlobLen > 65536 || 8 + keyBlobLen + 16 + 32 > raw.Length)
            {
                throw new InvalidDataException("Invalid DPAPI key header in vault.");
            }
            byte[] dpapiKeyBlob = new byte[keyBlobLen];
            Buffer.BlockCopy(raw, 8, dpapiKeyBlob, 0, keyBlobLen);

            int ivOffset = 8 + keyBlobLen;
            int macOffset = ivOffset + 16;
            int ctOffset = macOffset + 32;
            int ctLen = raw.Length - ctOffset;

            byte[] iv = new byte[16];
            byte[] storedMac = new byte[32];
            byte[] ciphertext = new byte[ctLen];
            Buffer.BlockCopy(raw, ivOffset, iv, 0, 16);
            Buffer.BlockCopy(raw, macOffset, storedMac, 0, 32);
            Buffer.BlockCopy(raw, ctOffset, ciphertext, 0, ctLen);

            // Unwrap 64-byte master key material (32B AES-256 + 32B HMAC-SHA256) using Windows DPAPI (CurrentUser)
            byte[] keyMaterial = ProtectedData.Unprotect(dpapiKeyBlob, DpapiEntropy, DataProtectionScope.CurrentUser);
            if (keyMaterial == null || keyMaterial.Length != 64)
            {
                throw new CryptographicException("Unexpected DPAPI key length.");
            }

            byte[] aesKey = new byte[32];
            byte[] hmacKey = new byte[32];
            Buffer.BlockCopy(keyMaterial, 0, aesKey, 0, 32);
            Buffer.BlockCopy(keyMaterial, 32, hmacKey, 0, 32);

            try
            {
                // Verify Encrypt-then-MAC over (Magic || keyBlobLen || dpapiKeyBlob || IV || ciphertext)
                byte[] computedMac;
                using (var hmac = new HMACSHA256(hmacKey))
                {
                    hmac.TransformBlock(raw, 0, 8 + keyBlobLen, null, 0);
                    hmac.TransformBlock(iv, 0, 16, null, 0);
                    hmac.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
                    computedMac = hmac.Hash;
                }
                if (!FixedTimeEquals(storedMac, computedMac))
                {
                    throw new CryptographicException("Vault integrity check (HMAC) failed.");
                }

                byte[] plainBytes;
                using (var aes = new AesCryptoServiceProvider())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = aesKey;
                    aes.IV = iv;
                    using (var ms = new MemoryStream())
                    using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
                    {
                        cs.Write(ciphertext, 0, ciphertext.Length);
                        cs.FlushFinalBlock();
                        plainBytes = ms.ToArray();
                    }
                }

                string jsonText = Encoding.UTF8.GetString(plainBytes);
                Array.Clear(plainBytes, 0, plainBytes.Length);
                VaultData data = _json.Deserialize<VaultData>(jsonText);
                if (data == null) data = new VaultData();
                if (data.credentials == null) data.credentials = new List<Credential>();
                if (data.neverSave == null) data.neverSave = new List<string>();
                return data;
            }
            finally
            {
                Array.Clear(keyMaterial, 0, keyMaterial.Length);
                Array.Clear(aesKey, 0, aesKey.Length);
                Array.Clear(hmacKey, 0, hmacKey.Length);
            }
        }

        private void SaveUnlocked(VaultData data)
        {
            string dir = Path.GetDirectoryName(_vaultPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string jsonText = _json.Serialize(data);
            byte[] plainBytes = Encoding.UTF8.GetBytes(jsonText);

            // Generate fresh random 64B key material + 16B IV every save, wrapped with Windows DPAPI (CurrentUser)
            byte[] keyMaterial = new byte[64];
            byte[] iv = new byte[16];
            using (var rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(keyMaterial);
                rng.GetBytes(iv);
            }

            byte[] aesKey = new byte[32];
            byte[] hmacKey = new byte[32];
            Buffer.BlockCopy(keyMaterial, 0, aesKey, 0, 32);
            Buffer.BlockCopy(keyMaterial, 32, hmacKey, 0, 32);

            try
            {
                byte[] dpapiKeyBlob = ProtectedData.Protect(keyMaterial, DpapiEntropy, DataProtectionScope.CurrentUser);
                byte[] keyBlobLenBytes = BitConverter.GetBytes(dpapiKeyBlob.Length);

                byte[] ciphertext;
                using (var aes = new AesCryptoServiceProvider())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = aesKey;
                    aes.IV = iv;
                    using (var ms = new MemoryStream())
                    using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        cs.Write(plainBytes, 0, plainBytes.Length);
                        cs.FlushFinalBlock();
                        ciphertext = ms.ToArray();
                    }
                }

                byte[] mac;
                using (var hmac = new HMACSHA256(hmacKey))
                {
                    hmac.TransformBlock(Magic, 0, 4, null, 0);
                    hmac.TransformBlock(keyBlobLenBytes, 0, 4, null, 0);
                    hmac.TransformBlock(dpapiKeyBlob, 0, dpapiKeyBlob.Length, null, 0);
                    hmac.TransformBlock(iv, 0, 16, null, 0);
                    hmac.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
                    mac = hmac.Hash;
                }

                string tmpPath = _vaultPath + ".tmp";
                string bakPath = _vaultPath + ".bak";
                using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    fs.Write(Magic, 0, 4);
                    fs.Write(keyBlobLenBytes, 0, 4);
                    fs.Write(dpapiKeyBlob, 0, dpapiKeyBlob.Length);
                    fs.Write(iv, 0, 16);
                    fs.Write(mac, 0, 32);
                    fs.Write(ciphertext, 0, ciphertext.Length);
                    fs.Flush(true);
                }

                if (File.Exists(_vaultPath))
                {
                    File.Replace(tmpPath, _vaultPath, bakPath, true);
                }
                else
                {
                    File.Move(tmpPath, _vaultPath);
                }
            }
            finally
            {
                Array.Clear(plainBytes, 0, plainBytes.Length);
                Array.Clear(keyMaterial, 0, keyMaterial.Length);
                Array.Clear(aesKey, 0, aesKey.Length);
                Array.Clear(hmacKey, 0, hmacKey.Length);
            }
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }

    internal static class CsvHelper
    {
        public static List<List<string>> Parse(string text)
        {
            var rows = new List<List<string>>();
            if (string.IsNullOrEmpty(text)) return rows;
            if (text.Length > 0 && text[0] == '\uFEFF') text = text.Substring(1);

            var row = new List<string>();
            var field = new StringBuilder();
            bool inQuotes = false;

            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (inQuotes)
                {
                    if (c == '"')
                    {
                        if (i + 1 < text.Length && text[i + 1] == '"')
                        {
                            field.Append('"');
                            i++;
                        }
                        else
                        {
                            inQuotes = false;
                        }
                    }
                    else
                    {
                        field.Append(c);
                    }
                }
                else
                {
                    if (c == '"' && field.Length == 0)
                    {
                        inQuotes = true;
                    }
                    else if (c == ',')
                    {
                        row.Add(field.ToString());
                        field.Length = 0;
                    }
                    else if (c == '\r' || c == '\n')
                    {
                        if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                        row.Add(field.ToString());
                        field.Length = 0;
                        if (row.Count > 1 || (row.Count == 1 && row[0].Length > 0))
                        {
                            rows.Add(row);
                        }
                        row = new List<string>();
                    }
                    else
                    {
                        field.Append(c);
                    }
                }
            }
            if (field.Length > 0 || row.Count > 0)
            {
                row.Add(field.ToString());
                if (row.Count > 1 || (row.Count == 1 && row[0].Length > 0))
                {
                    rows.Add(row);
                }
            }
            return rows;
        }

        public static string Escape(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            if (s.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0)
            {
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            }
            return s;
        }
    }

    internal static class Program
    {
        private const string HostVersion = "1.2.0";
        private static readonly JavaScriptSerializer Json = CreateSerializer();

        private static JavaScriptSerializer CreateSerializer()
        {
            var s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            s.RecursionLimit = 100;
            return s;
        }

        private static long NowMs()
        {
            return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
        }

        private static string DefaultVaultPath()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localAppData, "LadybirdPass", "vault.dat");
        }

        [STAThread]
        public static int Main(string[] args)
        {
            try
            {
                if (args != null && args.Length > 0 && args[0].StartsWith("--"))
                {
                    return RunCli(args);
                }
                RunNativeMessagingLoop();
                return 0;
            }
            catch (Exception ex)
            {
                try { Console.Error.WriteLine("LadybirdPassHost fatal: " + ex.Message); } catch { }
                return 1;
            }
        }

        private static int RunCli(string[] args)
        {
            var vault = new EncryptedVault(DefaultVaultPath());
            string cmd = args[0].ToLowerInvariant();

            if (cmd == "--status")
            {
                var data = vault.Load();
                Console.WriteLine("vault=" + vault.VaultPath);
                Console.WriteLine("exists=" + File.Exists(vault.VaultPath));
                Console.WriteLine("credentials=" + data.credentials.Count);
                Console.WriteLine("neverSave=" + data.neverSave.Count);
                return 0;
            }

            if (cmd == "--self-test")
            {
                string tmp = Path.Combine(Path.GetTempPath(), "lbpass_selftest_" + Guid.NewGuid().ToString("N") + ".dat");
                try
                {
                    var testVault = new EncryptedVault(tmp);
                    testVault.Modify(v =>
                    {
                        v.credentials.Add(new Credential
                        {
                            id = Guid.NewGuid().ToString("N"),
                            name = "Example",
                            origin = "https://example.com",
                            url = "https://example.com/login",
                            host = "example.com",
                            username = "user@example.com",
                            password = "S3cur3!Test#Password",
                            note = "self-test",
                            createdAt = NowMs(),
                            updatedAt = NowMs()
                        });
                        return true;
                    });
                    byte[] raw = File.ReadAllBytes(tmp);
                    string rawText = Encoding.UTF8.GetString(raw);
                    if (rawText.Contains("S3cur3!Test#Password") || rawText.Contains("user@example.com"))
                    {
                        Console.Error.WriteLine("FAIL: Plaintext leaked into vault file!");
                        return 2;
                    }
                    var loaded = testVault.Load();
                    if (loaded.credentials.Count != 1 || loaded.credentials[0].password != "S3cur3!Test#Password")
                    {
                        Console.Error.WriteLine("FAIL: Round-trip decrypt mismatch!");
                        return 3;
                    }
                    // Tamper test
                    raw[raw.Length - 1] ^= 0xFF;
                    File.WriteAllBytes(tmp, raw);
                    bool tamperCaught = false;
                    try { testVault.Load(); } catch (CryptographicException) { tamperCaught = true; }
                    if (!tamperCaught)
                    {
                        Console.Error.WriteLine("FAIL: Tamper detection failed!");
                        return 4;
                    }
                    // Public Suffix List checks (embedded resource must be present)
                    if (DomainHelper.GetRegistrableDomain("a.b.example.co.uk") != "example.co.uk"
                        || DomainHelper.GetRegistrableDomain("victim.github.io") != "victim.github.io"
                        || DomainHelper.GetRegistrableDomain("evil.github.io") != "evil.github.io"
                        || DomainHelper.GetRegistrableDomain("github.io") != ""
                        || DomainHelper.GetRegistrableDomain("x.vercel.app") != "x.vercel.app"
                        || DomainHelper.MatchScore("https://evil.github.io", "evil.github.io", "evil.github.io",
                            new Credential { origin = "https://victim.github.io", host = "victim.github.io" }) != 0
                        || DomainHelper.MatchScore("https://login.example.com", "login.example.com", "example.com",
                            new Credential { origin = "https://example.com", host = "example.com" }) != 50)
                    {
                        Console.Error.WriteLine("FAIL: Public Suffix List checks failed (missing PSL resource?)");
                        return 5;
                    }
                    Console.WriteLine("SELF-TEST PASS (DPAPI + AES-256-CBC + HMAC-SHA256 verified)");
                    return 0;
                }
                finally
                {
                    try { File.Delete(tmp); } catch { }
                    try { File.Delete(tmp + ".bak"); } catch { }
                }
            }

            if (cmd == "--import-never-save-list" && args.Length >= 2)
            {
                string path = args[1];
                string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                int added = vault.Modify(v =>
                {
                    var set = new HashSet<string>(v.neverSave, StringComparer.OrdinalIgnoreCase);
                    int count = 0;
                    foreach (string line in lines)
                    {
                        string o, h;
                        if (DomainHelper.TryParseUrl(line, out o, out h))
                        {
                            if (set.Add(o))
                            {
                                v.neverSave.Add(o);
                                count++;
                            }
                        }
                    }
                    return count;
                });
                Console.WriteLine("Imported never-save entries: " + added);
                return 0;
            }

            if (cmd == "--import-chrome-csv" && args.Length >= 2)
            {
                string path = args[1];
                bool shred = args.Any(a => a.Equals("--shred", StringComparison.OrdinalIgnoreCase));
                string csvText = File.ReadAllText(path, Encoding.UTF8);
                var res = ImportChromeCsv(vault, csvText);
                Console.WriteLine(Json.Serialize(res));
                if (shred && File.Exists(path))
                {
                    ShredFile(path);
                    Console.WriteLine("Shredded source CSV.");
                }
                return 0;
            }

            Console.Error.WriteLine("Unknown CLI command: " + cmd);
            return 1;
        }

        private static void ShredFile(string path)
        {
            try
            {
                var fi = new FileInfo(path);
                long len = fi.Length;
                if (len > 0)
                {
                    byte[] zeros = new byte[Math.Min(len, 65536)];
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        long remaining = len;
                        while (remaining > 0)
                        {
                            int chunk = (int)Math.Min(remaining, zeros.Length);
                            fs.Write(zeros, 0, chunk);
                            remaining -= chunk;
                        }
                        fs.Flush(true);
                    }
                }
                File.Delete(path);
            }
            catch { }
        }

        private static void RunNativeMessagingLoop()
        {
            var vault = new EncryptedVault(DefaultVaultPath());
            Stream stdin = Console.OpenStandardInput();
            Stream stdout = Console.OpenStandardOutput();

            while (true)
            {
                byte[] lenBuf = ReadExact(stdin, 4);
                if (lenBuf == null) break;
                uint msgLen = BitConverter.ToUInt32(lenBuf, 0);
                if (msgLen == 0 || msgLen > 32 * 1024 * 1024) break;

                byte[] payload = ReadExact(stdin, (int)msgLen);
                if (payload == null) break;

                string jsonIn = Encoding.UTF8.GetString(payload);
                Dictionary<string, object> response;
                object reqId = null;
                try
                {
                    var req = Json.Deserialize<Dictionary<string, object>>(jsonIn);
                    if (req != null && req.ContainsKey("reqId")) reqId = req["reqId"];
                    response = HandleRequest(vault, req);
                }
                catch (Exception ex)
                {
                    response = new Dictionary<string, object>
                    {
                        { "ok", false },
                        { "error", ex.Message }
                    };
                }
                if (reqId != null) response["reqId"] = reqId;

                byte[] outBytes = Encoding.UTF8.GetBytes(Json.Serialize(response));
                byte[] outLen = BitConverter.GetBytes((uint)outBytes.Length);
                stdout.Write(outLen, 0, 4);
                stdout.Write(outBytes, 0, outBytes.Length);
                stdout.Flush();
            }
        }

        private static byte[] ReadExact(Stream s, int count)
        {
            byte[] buf = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int n = s.Read(buf, offset, count - offset);
                if (n <= 0) return null;
                offset += n;
            }
            return buf;
        }

        private static string GetStr(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return "";
            return d[key].ToString();
        }

        private static Dictionary<string, object> HandleRequest(EncryptedVault vault, Dictionary<string, object> req)
        {
            string action = GetStr(req, "action");

            if (action == "ping")
            {
                var v = vault.Load();
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "version", HostVersion },
                    { "encryption", "Windows DPAPI (CurrentUser) + AES-256-CBC + HMAC-SHA256" },
                    { "count", v.credentials.Count },
                    { "neverSaveCount", v.neverSave.Count }
                };
            }

            if (action == "getForUrl")
            {
                string url = GetStr(req, "url");
                string origin, host;
                if (!DomainHelper.TryParseUrl(url, out origin, out host))
                {
                    return new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "matches", new List<object>() },
                        { "isNeverSave", false }
                    };
                }
                string reg = DomainHelper.GetRegistrableDomain(host);
                var v = vault.Load();
                bool isNeverSave = v.neverSave.Any(ns => ns.Equals(origin, StringComparison.OrdinalIgnoreCase));

                var scored = new List<Dictionary<string, object>>();
                foreach (var c in v.credentials)
                {
                    int score = DomainHelper.MatchScore(origin, host, reg, c);
                    if (score > 0)
                    {
                        scored.Add(new Dictionary<string, object>
                        {
                            { "id", c.id },
                            { "name", c.name ?? c.host ?? "" },
                            { "origin", c.origin ?? "" },
                            { "url", c.url ?? "" },
                            { "host", c.host ?? "" },
                            { "username", c.username ?? "" },
                            { "password", c.password ?? "" },
                            { "note", c.note ?? "" },
                            { "score", score },
                            { "exactOrigin", score >= 100 },
                            { "lastUsedAt", c.lastUsedAt },
                            { "useCount", c.useCount }
                        });
                    }
                }
                scored.Sort((a, b) =>
                {
                    int cmp = ((int)b["score"]).CompareTo((int)a["score"]);
                    if (cmp != 0) return cmp;
                    cmp = ((long)b["lastUsedAt"]).CompareTo((long)a["lastUsedAt"]);
                    if (cmp != 0) return cmp;
                    return ((int)b["useCount"]).CompareTo((int)a["useCount"]);
                });

                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "origin", origin },
                    { "host", host },
                    { "matches", scored },
                    { "isNeverSave", isNeverSave }
                };
            }

            if (action == "save")
            {
                string rawUrl = GetStr(req, "url");
                if (string.IsNullOrEmpty(rawUrl)) rawUrl = GetStr(req, "origin");
                string origin, host;
                if (!DomainHelper.TryParseUrl(rawUrl, out origin, out host))
                {
                    return new Dictionary<string, object> { { "ok", false }, { "error", "Invalid URL" } };
                }
                string username = GetStr(req, "username").Trim();
                string password = GetStr(req, "password");
                string name = GetStr(req, "name").Trim();
                string note = GetStr(req, "note");
                if (string.IsNullOrEmpty(name)) name = host;
                if (string.IsNullOrEmpty(password))
                {
                    return new Dictionary<string, object> { { "ok", false }, { "error", "Password cannot be empty" } };
                }

                long now = NowMs();
                return vault.Modify(v =>
                {
                    // Remove from neverSave if user explicitly saves
                    v.neverSave.RemoveAll(ns => ns.Equals(origin, StringComparison.OrdinalIgnoreCase));

                    var existing = v.credentials.FirstOrDefault(c =>
                        string.Equals(c.origin, origin, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(c.username ?? "", username, StringComparison.OrdinalIgnoreCase));

                    if (existing != null)
                    {
                        existing.password = password;
                        existing.url = rawUrl;
                        if (!string.IsNullOrEmpty(name)) existing.name = name;
                        if (!string.IsNullOrEmpty(note)) existing.note = note;
                        existing.updatedAt = now;
                        existing.lastUsedAt = now;
                        return new Dictionary<string, object>
                        {
                            { "ok", true },
                            { "result", "updated" },
                            { "id", existing.id }
                        };
                    }

                    var cred = new Credential
                    {
                        id = Guid.NewGuid().ToString("N"),
                        name = name,
                        origin = origin,
                        url = rawUrl,
                        host = host,
                        username = username,
                        password = password,
                        note = note,
                        createdAt = now,
                        updatedAt = now,
                        lastUsedAt = now,
                        useCount = 1
                    };
                    v.credentials.Add(cred);
                    return new Dictionary<string, object>
                    {
                        { "ok", true },
                        { "result", "created" },
                        { "id", cred.id }
                    };
                });
            }

            if (action == "update")
            {
                string id = GetStr(req, "id");
                string rawUrl = GetStr(req, "url");
                if (string.IsNullOrEmpty(rawUrl)) rawUrl = GetStr(req, "origin");
                string origin, host;
                if (!DomainHelper.TryParseUrl(rawUrl, out origin, out host))
                {
                    return new Dictionary<string, object> { { "ok", false }, { "error", "Invalid URL" } };
                }
                string username = GetStr(req, "username").Trim();
                string password = GetStr(req, "password");
                string name = GetStr(req, "name").Trim();
                string note = GetStr(req, "note");
                if (string.IsNullOrEmpty(name)) name = host;

                long now = NowMs();
                return vault.Modify(v =>
                {
                    var existing = v.credentials.FirstOrDefault(c => c.id == id);
                    if (existing == null)
                    {
                        return new Dictionary<string, object> { { "ok", false }, { "error", "Credential not found" } };
                    }
                    existing.name = name;
                    existing.origin = origin;
                    existing.url = rawUrl;
                    existing.host = host;
                    existing.username = username;
                    existing.password = password;
                    existing.note = note;
                    existing.updatedAt = now;
                    return new Dictionary<string, object> { { "ok", true }, { "id", existing.id } };
                });
            }

            if (action == "delete")
            {
                string id = GetStr(req, "id");
                return vault.Modify(v =>
                {
                    int removed = v.credentials.RemoveAll(c => c.id == id);
                    return new Dictionary<string, object> { { "ok", removed > 0 }, { "removed", removed } };
                });
            }

            if (action == "markUsed")
            {
                string id = GetStr(req, "id");
                long now = NowMs();
                return vault.Modify(v =>
                {
                    var c = v.credentials.FirstOrDefault(x => x.id == id);
                    if (c != null)
                    {
                        c.lastUsedAt = now;
                        c.useCount++;
                    }
                    return new Dictionary<string, object> { { "ok", true } };
                });
            }

            if (action == "listAll")
            {
                string q = GetStr(req, "query").Trim().ToLowerInvariant();
                var v = vault.Load();
                IEnumerable<Credential> items = v.credentials;
                if (!string.IsNullOrEmpty(q))
                {
                    items = items.Where(c =>
                        (c.name ?? "").ToLowerInvariant().Contains(q) ||
                        (c.host ?? "").ToLowerInvariant().Contains(q) ||
                        (c.origin ?? "").ToLowerInvariant().Contains(q) ||
                        (c.username ?? "").ToLowerInvariant().Contains(q) ||
                        (c.note ?? "").ToLowerInvariant().Contains(q));
                }
                var list = items
                    .OrderBy(c => c.host ?? "", StringComparer.OrdinalIgnoreCase)
                    .ThenBy(c => c.username ?? "", StringComparer.OrdinalIgnoreCase)
                    .ToList();

                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "credentials", list },
                    { "neverSave", v.neverSave.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList() },
                    { "total", v.credentials.Count }
                };
            }

            if (action == "addNeverSave")
            {
                string rawUrl = GetStr(req, "url");
                if (string.IsNullOrEmpty(rawUrl)) rawUrl = GetStr(req, "origin");
                string origin, host;
                if (!DomainHelper.TryParseUrl(rawUrl, out origin, out host))
                {
                    return new Dictionary<string, object> { { "ok", false }, { "error", "Invalid URL" } };
                }
                return vault.Modify(v =>
                {
                    if (!v.neverSave.Any(ns => ns.Equals(origin, StringComparison.OrdinalIgnoreCase)))
                    {
                        v.neverSave.Add(origin);
                    }
                    return new Dictionary<string, object> { { "ok", true }, { "origin", origin } };
                });
            }

            if (action == "removeNeverSave")
            {
                string origin = GetStr(req, "origin");
                return vault.Modify(v =>
                {
                    int removed = v.neverSave.RemoveAll(ns => ns.Equals(origin, StringComparison.OrdinalIgnoreCase));
                    return new Dictionary<string, object> { { "ok", true }, { "removed", removed } };
                });
            }

            if (action == "importCsv")
            {
                string csvText = GetStr(req, "csvText");
                return ImportChromeCsv(vault, csvText);
            }

            if (action == "exportCsv")
            {
                var v = vault.Load();
                var sb = new StringBuilder();
                sb.AppendLine("name,url,username,password,note");
                foreach (var c in v.credentials.OrderBy(x => x.host ?? "", StringComparer.OrdinalIgnoreCase))
                {
                    sb.Append(CsvHelper.Escape(c.name)).Append(',')
                      .Append(CsvHelper.Escape(string.IsNullOrEmpty(c.url) ? c.origin : c.url)).Append(',')
                      .Append(CsvHelper.Escape(c.username)).Append(',')
                      .Append(CsvHelper.Escape(c.password)).Append(',')
                      .AppendLine(CsvHelper.Escape(c.note));
                }
                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "csvText", sb.ToString() },
                    { "count", v.credentials.Count }
                };
            }

            return new Dictionary<string, object> { { "ok", false }, { "error", "Unknown action: " + action } };
        }

        private static Dictionary<string, object> ImportChromeCsv(EncryptedVault vault, string csvText)
        {
            var rows = CsvHelper.Parse(csvText);
            if (rows.Count < 2)
            {
                return new Dictionary<string, object> { { "ok", false }, { "error", "CSV appears empty or has no rows." } };
            }

            var header = rows[0].Select(h => (h ?? "").Trim().ToLowerInvariant()).ToList();
            int idxName = header.IndexOf("name");
            int idxUrl = header.IndexOf("url");
            int idxUser = header.IndexOf("username");
            int idxPass = header.IndexOf("password");
            int idxNote = header.IndexOf("note");

            // Fallback positional Chrome CSV: name,url,username,password,note
            if (idxUrl < 0 || idxPass < 0)
            {
                return new Dictionary<string, object> { { "ok", false }, { "error", "Unrecognised CSV header. Expected Chrome format: name,url,username,password,note" } };
            }

            long now = NowMs();
            int added = 0, updated = 0, skipped = 0;

            vault.Modify(v =>
            {
                for (int i = 1; i < rows.Count; i++)
                {
                    var r = rows[i];
                    string rawUrl = idxUrl < r.Count ? r[idxUrl].Trim() : "";
                    string username = (idxUser >= 0 && idxUser < r.Count) ? r[idxUser].Trim() : "";
                    string password = idxPass < r.Count ? r[idxPass] : "";
                    string name = (idxName >= 0 && idxName < r.Count) ? r[idxName].Trim() : "";
                    string note = (idxNote >= 0 && idxNote < r.Count) ? r[idxNote] : "";

                    if (string.IsNullOrEmpty(rawUrl) || string.IsNullOrEmpty(password))
                    {
                        skipped++;
                        continue;
                    }
                    string origin, host;
                    if (!DomainHelper.TryParseUrl(rawUrl, out origin, out host))
                    {
                        // Still keep android:// or non-http entries under their raw origin so nothing is lost
                        origin = rawUrl;
                        host = string.IsNullOrEmpty(name) ? rawUrl : name;
                    }
                    if (string.IsNullOrEmpty(name)) name = host;

                    var existing = v.credentials.FirstOrDefault(c =>
                        string.Equals(c.origin, origin, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(c.username ?? "", username, StringComparison.OrdinalIgnoreCase));

                    if (existing != null)
                    {
                        if (existing.password != password || existing.note != note)
                        {
                            existing.password = password;
                            if (!string.IsNullOrEmpty(note)) existing.note = note;
                            existing.updatedAt = now;
                            updated++;
                        }
                        else
                        {
                            skipped++;
                        }
                    }
                    else
                    {
                        v.credentials.Add(new Credential
                        {
                            id = Guid.NewGuid().ToString("N"),
                            name = name,
                            origin = origin,
                            url = rawUrl,
                            host = host,
                            username = username,
                            password = password,
                            note = note,
                            createdAt = now,
                            updatedAt = now,
                            lastUsedAt = 0,
                            useCount = 0
                        });
                        added++;
                    }
                }
                return true;
            });

            var finalVault = vault.Load();
            return new Dictionary<string, object>
            {
                { "ok", true },
                { "added", added },
                { "updated", updated },
                { "skipped", skipped },
                { "total", finalVault.credentials.Count }
            };
        }
    }
}
