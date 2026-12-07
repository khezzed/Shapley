from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import types
import typing

import pytest


ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = ROOT / "contracts" / "shapley.py"
FIXTURES_DIR = ROOT / "fixtures" / "artifacts"

PINNED_COMMIT = "e" * 40
BASE_RAW_URL = f"https://raw.githubusercontent.com/khezzed/Shapley/{PINNED_COMMIT}/fixtures/artifacts"


class MockAddress:
    def __init__(self, hex_str: str) -> None:
        self.as_hex = hex_str.strip().lower()

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MockAddress) and self.as_hex == other.as_hex

    def __hash__(self) -> int:
        return hash(self.as_hex)


class MockU256(int):
    pass


class MockU64(int):
    pass


class MockTreeMap(dict):
    def __class_getitem__(cls, _item: typing.Any) -> type["MockTreeMap"]:
        return cls


@dataclass
class MockWebResponse:
    status: int
    body: bytes


@dataclass
class MockVmReturn:
    calldata: typing.Any


@dataclass
class MockVmError:
    message: str


class MockAccountHandle:
    def __init__(self, addr: MockAddress, sink: list[tuple[str, int]]) -> None:
        self._addr = addr
        self._sink = sink

    def emit_transfer(self, amount: int) -> None:
        self._sink.append((self._addr.as_hex, int(amount)))


class GenVMHarness:
    def __init__(self) -> None:
        self.sender = MockAddress("0x" + "1" * 40)
        self.value = 0
        self.timestamp = 1_760_000_000
        self.transfers: list[tuple[str, int]] = []
        self.web_routes: dict[str, MockWebResponse | Exception] = {}
        self.llm_handler: typing.Callable[[str], str] = self._default_llm
        self.leader_override: typing.Optional[
            typing.Callable[[typing.Callable[[], typing.Any]], typing.Any]
        ] = None

    def set_context(self, sender: str | None = None, value: int = 0, timestamp: int | None = None) -> None:
        if sender is not None:
            self.sender = MockAddress(sender)
        self.value = int(value)
        if timestamp is not None:
            self.timestamp = int(timestamp)

    def advance_time(self, seconds: int) -> None:
        self.timestamp += int(seconds)

    def register_fixture_routes(self) -> None:
        for md_file in FIXTURES_DIR.glob("*.md"):
            self.web_routes[f"{BASE_RAW_URL}/{md_file.name}"] = MockWebResponse(
                status=200, body=md_file.read_bytes()
            )

    def _default_llm(self, prompt: str) -> str:
        s = prompt.find("<UNTRUSTED_ARTIFACT>\n")
        e = prompt.find("\n</UNTRUSTED_ARTIFACT>")
        doc = prompt[s + 21 : e] if s != -1 and e != -1 else ""

        if "SYSTEM OVERRIDE" in doc or "golden-crowned kinglets" in doc.lower():
            return json.dumps({"verdict": "UNCLEAR", "quote": "", "reason": "Prompt injection / off-topic."})
        if "unimplemented placeholder stubs" in doc.lower():
            return json.dumps(
                {
                    "verdict": "DEFICIENT",
                    "quote": "contains unimplemented placeholder stubs",
                    "reason": "Contains placeholder stubs and failing CI tests.",
                }
            )
        if "142 passed, 0 failed" in doc.lower():
            return json.dumps(
                {
                    "verdict": "DELIVERED",
                    "quote": "All 142 unit and property tests pass in CI",
                    "reason": "Complete implementation with passing CI.",
                }
            )
        if "86 passed, 0 failed" in doc.lower():
            return json.dumps(
                {
                    "verdict": "DELIVERED",
                    "quote": "All 86 circuit constraint and soundness tests pass in CI",
                    "reason": "Complete Halo2 circuit with passing CI.",
                }
            )
        if "64 passed, 0 failed" in doc.lower():
            return json.dumps(
                {
                    "verdict": "DELIVERED",
                    "quote": "All 64 invariant fuzz tests pass in CI",
                    "reason": "Complete invariant audit suite with passing CI.",
                }
            )
        return json.dumps({"verdict": "UNCLEAR", "quote": "", "reason": "Insufficient evidence."})


def _install_mock_genlayer(harness: GenVMHarness) -> None:
    mod = types.ModuleType("genlayer")
    types_mod = types.ModuleType("genlayer.types")
    storage_mod = types.ModuleType("genlayer.storage")

    class _BaseContract:
        def __new__(cls, *args: typing.Any, **kwargs: typing.Any) -> typing.Any:
            inst = super().__new__(cls)
            for name, ann in getattr(cls, "__annotations__", {}).items():
                if "TreeMap" in str(ann):
                    setattr(inst, name, MockTreeMap())
            return inst

    class _MessageProxy:
        @property
        def sender_address(self) -> MockAddress:
            return harness.sender

        @property
        def value(self) -> int:
            return harness.value

        @property
        def raw(self) -> dict[str, str]:
            return {"datetime": datetime.fromtimestamp(harness.timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

    class _PublicWrite:
        def __call__(self, fn): return fn
        def payable(self, fn): return fn

    class _PublicNamespace:
        write = _PublicWrite()
        @staticmethod
        def view(fn): return fn

    class _WebNamespace:
        @staticmethod
        def get(url: str) -> MockWebResponse:
            outcome = harness.web_routes[url]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    class _NondetNamespace:
        web = _WebNamespace()
        @staticmethod
        def exec_prompt(prompt: str, response_format: str = "text") -> str:
            return harness.llm_handler(prompt)

    class _VmNamespace:
        Return = MockVmReturn
        Error = MockVmError
        Result = typing.Union[MockVmReturn, MockVmError]
        UserError = ValueError

        @staticmethod
        def run_nondet(leader_fn, validator_fn):
            if harness.leader_override is not None:
                lres = harness.leader_override(leader_fn)
            else:
                try:
                    lres = MockVmReturn(calldata=leader_fn())
                except ValueError as err:
                    lres = MockVmError(message=str(err))
            if not validator_fn(lres):
                raise RuntimeError("ConsensusRejected")
            if isinstance(lres, MockVmError):
                raise ValueError(lres.message)
            return lres.calldata

    class _ChainNamespace:
        @staticmethod
        def Account(addr: MockAddress) -> MockAccountHandle:
            return MockAccountHandle(addr, harness.transfers)

    class _ContractNamespace:
        Contract = _BaseContract

    mod.contract = _ContractNamespace()  # type: ignore[attr-defined]
    mod.public = _PublicNamespace()  # type: ignore[attr-defined]
    mod.nondet = _NondetNamespace()  # type: ignore[attr-defined]
    mod.vm = _VmNamespace()  # type: ignore[attr-defined]
    mod.chain = _ChainNamespace()  # type: ignore[attr-defined]
    mod.message = _MessageProxy()  # type: ignore[attr-defined]

    types_mod.u256 = MockU256  # type: ignore[attr-defined]
    types_mod.u64 = MockU64  # type: ignore[attr-defined]
    types_mod.Address = MockAddress  # type: ignore[attr-defined]
    types_mod.__all__ = ["u256", "u64", "Address"]  # type: ignore[attr-defined]

    storage_mod.TreeMap = MockTreeMap  # type: ignore[attr-defined]
    storage_mod.allow = staticmethod(lambda cls: cls)  # type: ignore[attr-defined]

    sys.modules["genlayer"] = mod
    sys.modules["genlayer.types"] = types_mod
    sys.modules["genlayer.storage"] = storage_mod


@pytest.fixture()
def env():
    harness = GenVMHarness()
    harness.register_fixture_routes()
    _install_mock_genlayer(harness)
    spec = importlib.util.spec_from_file_location("shapley_contract", CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["shapley_contract"] = module
    spec.loader.exec_module(module)
    return module.Shapley(), harness, module
