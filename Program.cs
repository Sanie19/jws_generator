using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

if (args.Length != 3)
{
    Console.WriteLine("Usage:");
    Console.WriteLine("dotnet run <jsonFile> <hsa|rsa> <secret|pfx>");
    return;
}

string jsonPath = args[0];
string mode = args[1].ToLower();
string keyInput = args[2];

if (!File.Exists(jsonPath))
{
    Console.WriteLine("JSON file not found");
    return;
}

string payload = File.ReadAllText(jsonPath);

var handler = new JwtSecurityTokenHandler();
SecurityKey key;
SigningCredentials creds;

if (mode == "hsa")
{
    // HS256
    var secretBytes = Encoding.UTF8.GetBytes(keyInput);
    key = new SymmetricSecurityKey(secretBytes);
    creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
}
else if (mode == "rsa")
{
    // RSA using PFX
    if (!File.Exists(keyInput))
    {
        Console.WriteLine("PFX file not found");
        return;
    }

    // var cert = new X509Certificate2(keyInput, "");

    var cert = X509CertificateLoader.LoadPkcs12FromFile(
     keyInput,
     password: ""
    );
    key = new X509SecurityKey(cert);
    creds = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
}
else
{
    Console.WriteLine("Invalid mode. Use hsa or rsa");
    return;
}

var token = new JwtSecurityToken(
    claims: null,
    signingCredentials: creds
);

string header = handler.WriteToken(token).Split('.')[0];
string payloadBase64 = Base64UrlEncoder.Encode(payload);

string unsignedToken = $"{header}.{payloadBase64}";

var signatureProvider = key
    .CryptoProviderFactory
    .CreateForSigning(key, creds.Algorithm);

byte[] signature = signatureProvider.Sign(Encoding.UTF8.GetBytes(unsignedToken));
string signatureBase64 = Base64UrlEncoder.Encode(signature);

string jws = $"{unsignedToken}.{signatureBase64}";

File.WriteAllText("output.jws", jws);

Console.WriteLine("JWS created → output.jws");

//Console.WriteLine(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));