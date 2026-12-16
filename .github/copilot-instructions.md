# Copilot instructions

- Use `[TestMethod]` for MSTest tests. For multiple cases, use `[DynamicData]` with an `IEnumerable<object[]>` data source instead of `[DataTestMethod]`.
- Put each entry in a collection initializer on its own line.
- Keep simple statements on one line when they fit.
