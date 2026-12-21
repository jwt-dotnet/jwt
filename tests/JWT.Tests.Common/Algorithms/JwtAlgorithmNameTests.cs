using FluentAssertions;
using JWT.Algorithms;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Tests.Algorithms
{
    [TestClass]
    public class JwtAlgorithmNameTests
    {
        [DataRow(JwtAlgorithmName.None, 0)]
        [DataRow(JwtAlgorithmName.HS256, 1)]
        [DataRow(JwtAlgorithmName.HS384, 2)]
        [DataRow(JwtAlgorithmName.HS512, 3)]
        [DataRow(JwtAlgorithmName.RS256, 4)]
        [DataRow(JwtAlgorithmName.RS384, 5)]
        [DataRow(JwtAlgorithmName.RS512, 6)]
        [DataRow(JwtAlgorithmName.RS1024, 7)]
        [DataRow(JwtAlgorithmName.RS2048, 8)]
        [DataRow(JwtAlgorithmName.RS4096, 9)]
        [DataRow(JwtAlgorithmName.ES256, 10)]
        [DataRow(JwtAlgorithmName.ES384, 11)]
        [DataRow(JwtAlgorithmName.ES512, 12)]
        [DataRow(JwtAlgorithmName.EdDSA, 13)]
        [TestMethod]
        public void Algorithm_Should_Have_Sequential_Numeric_Value(JwtAlgorithmName algorithm, int expected)
        {
            ((int)algorithm).Should().Be(expected);
        }
    }
}
