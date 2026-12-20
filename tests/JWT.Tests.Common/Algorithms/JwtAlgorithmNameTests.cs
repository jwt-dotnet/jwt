using FluentAssertions;
using JWT.Algorithms;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Tests.Algorithms
{
    [TestClass]
    public class JwtAlgorithmNameTests
    {
        [DataRow(JwtAlgorithmName.HS256, 0)]
        [DataRow(JwtAlgorithmName.HS384, 1)]
        [DataRow(JwtAlgorithmName.HS512, 2)]
        [DataRow(JwtAlgorithmName.RS256, 3)]
        [DataRow(JwtAlgorithmName.RS384, 4)]
        [DataRow(JwtAlgorithmName.RS512, 5)]
        [DataRow(JwtAlgorithmName.RS1024, 6)]
        [DataRow(JwtAlgorithmName.RS2048, 7)]
        [DataRow(JwtAlgorithmName.RS4096, 8)]
        [DataRow(JwtAlgorithmName.ES256, 9)]
        [DataRow(JwtAlgorithmName.ES384, 10)]
        [DataRow(JwtAlgorithmName.ES512, 11)]
        [DataRow(JwtAlgorithmName.None, 12)]
        [DataRow(JwtAlgorithmName.EdDSA, 13)]
        [TestMethod]
        public void Algorithm_Should_Preserve_Numeric_Value(JwtAlgorithmName algorithm, int expected)
        {
            ((int)algorithm).Should().Be(expected);
        }
    }
}
