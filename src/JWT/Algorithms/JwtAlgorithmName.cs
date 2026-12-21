namespace JWT.Algorithms
{
    /// <summary>
    /// Enum representing the various Jwt Hash Algorithms.
    /// </summary>
    public enum JwtAlgorithmName
    {
        /// <summary>
        /// Algorithm used when no signing is wanted
        /// </summary>
        None = 0,

        /// <summary>
        /// HMAC using SHA-256
        /// </summary>
        HS256 = 1,

        /// <summary>
        /// HMAC using SHA-384
        /// </summary>
        HS384 = 2,

        /// <summary>
        /// HMAC using SHA-512
        /// </summary>
        HS512 = 3,

        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-256
        /// </summary>
        RS256 = 4,

        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-384
        /// </summary>
        RS384 = 5,

        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-512
        /// </summary>
        RS512 = 6,

        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-1024
        /// </summary>
        RS1024 = 7,

        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-2048
        /// </summary>
        RS2048 = 8,

        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-4096
        /// </summary>
        RS4096 = 9,

        /// <summary>
        /// ECDSA using SHA-256
        /// </summary>
        ES256 = 10,

        /// <summary>
        /// ECDSA using SHA-384
        /// </summary>
        ES384 = 11,

        /// <summary>
        /// ECDSA using SHA-512
        /// </summary>
        ES512 = 12,

        /// <summary>
        /// Edwards-curve Digital Signature Algorithm
        /// </summary>
        EdDSA = 13
    }
}