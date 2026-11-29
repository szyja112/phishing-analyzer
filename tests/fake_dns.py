"""FakeResolver: an in-memory TXT resolver, so no test ever sends a real DNS query."""

from phishing_analyzer.dns_resolver import DnsTempError


class FakeResolver:
    def __init__(
        self, records: dict[str, list[str]] | None = None, failing: set[str] | None = None
    ) -> None:
        self.records = {name.lower(): values for name, values in (records or {}).items()}
        self.failing = {name.lower() for name in (failing or set())}
        self.queries: list[str] = []

    def txt(self, name: str) -> list[str]:
        name = name.lower().rstrip(".")
        self.queries.append(name)
        if name in self.failing or "*" in self.failing:
            raise DnsTempError(f"simulated DNS failure for {name}")
        return list(self.records.get(name, []))
