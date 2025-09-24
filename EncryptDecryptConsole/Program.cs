using System.Security.Cryptography;

var plainText = await File.ReadAllTextAsync("plaintext.txt");

var masterKey = RandomNumberGenerator.GetBytes(32);

var encryptedText = Encrypt(plainText, masterKey);

Console.WriteLine($"Encrypted Text: {encryptedText}");

var decryptedText = Decrypt(encryptedText, masterKey);

Console.WriteLine($"Decrypted Text: {decryptedText}");

const int iVSize = 16;
static string Encrypt(string plainText, byte[] masterKey)
{
    try
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = masterKey;
        aes.IV = RandomNumberGenerator.GetBytes(iVSize);

        using var memoryStream = new MemoryStream();
        memoryStream.Write(aes.IV, 0, iVSize);

        using (var encryptor = aes.CreateEncryptor())
        using (var cryptoStream = new CryptoStream(memoryStream, encryptor, CryptoStreamMode.Write))
        using (var streamWriter = new StreamWriter(cryptoStream))
        {
            streamWriter.Write(plainText);
        }

        return Convert.ToBase64String(memoryStream.ToArray());
    }
    catch (CryptographicException ex)
    {
        throw new InvalidOperationException("Encryption failed", ex);
    }
}
static string Decrypt(string cipherText, byte[] masterKey)
{
    try
    {
        var cipherData = Convert.FromBase64String(cipherText);

        if (cipherData.Length < iVSize)
        {
            throw new ArgumentException("Invalid encrypted text");
        }

        var iv = new byte[iVSize];
        var encryptedData = new byte[cipherData.Length - iVSize];

        Buffer.BlockCopy(cipherData, 0, iv, 0, iVSize);
        Buffer.BlockCopy(cipherData, iVSize, encryptedData, 0, encryptedData.Length);

        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = masterKey;
        aes.IV = iv;

        using var memoryStream = new MemoryStream(encryptedData);
        using var decryptor = aes.CreateDecryptor();
        using var cryptoStream = new CryptoStream(memoryStream, decryptor, CryptoStreamMode.Read);
        using var streamReader = new StreamReader(cryptoStream);

        return streamReader.ReadToEnd();
    }
    catch (CryptographicException ex)
    {
        throw new InvalidOperationException("Decryption failed", ex);
    }
}

const int SatlSize = 16;
const int HashSize = 32;
const int Iterations = 100000;


var password = "MySecurePassword";
var hasheds = HashPassword(password);

Console.WriteLine($"Hashed Password: {hasheds.Item1}");
Console.WriteLine($"Salt: {hasheds.Item2}");

Console.WriteLine($"Password Verification: {VerifyPassword(password, hasheds.Item1+1, hasheds.Item2)}");

Console.ReadLine();
static (string, string) HashPassword(string password)
{
    var salt = RandomNumberGenerator.GetBytes(16);
    var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA512, HashSize);

    return (Convert.ToHexString(hash), Convert.ToHexString(salt));
}
static bool VerifyPassword(string password, string storedHash, string salt)
{
    var inputHash = Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromHexString(salt), Iterations, HashAlgorithmName.SHA512, HashSize);
    return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(storedHash), inputHash);   
}
