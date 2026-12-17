# Upstream defects

| ID | Crate | Version | Location | Status | Severity | Summary | Witness |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PE-001 | percent-encoding | 2.3.2 | upstream/src/ascii_set.rs:58,64 | confirmed | low | AsciiSet::add and AsciiSet::remove panic on bytes >= 128 without documenting the ASCII precondition. | AsciiSet::EMPTY.add(128) and AsciiSet::EMPTY.remove(128) each index word 128 / 32 = 4 in a four-word array. |
