# Copilot instructions

## Versioning

- Whenever `Version` is updated, set `FileVersion` and `AssemblyVersion` to the same major version with the remaining components set to `0` (for example, `13.0.0.0`).

## Production code

- Put each entry in an object or collection initializer on its own line.
- Keep simple statements on one line when they fit.
- Mark all lambdas `static` whenever feasible
- Use `is null` and `is not null` instead of `== null` and `!= null`
- Elide async/await and return the task directly whenever possible

## Testing

- This repo uses MSTest
- Decorate test methods with `[TestMethod]`, no `[DataTestMethod]`. Place the attribute on the bottom of the list.
- For multiple cases, use `[DataRow]` whenever feasible, e.g. when the arguments are primitives. Otherwise, use `[DynamicData]`. However, do not pass `DynamicDataSourceType`, let it be inferred by the framework
