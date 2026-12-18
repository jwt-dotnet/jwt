# Copilot instructions

- Use `[TestMethod]` for MSTest tests; do not use `[DataTestMethod]`.
- For multiple cases, use `[DynamicData]` with an `IEnumerable<object[]>` data source. Do not pass `DynamicDataSourceType`; let it be inferred.
- Put each entry in a collection initializer on its own line.
- Keep simple statements on one line when they fit.
