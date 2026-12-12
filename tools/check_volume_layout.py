"""Derive the public FDRVPARA layout without reading firmware bytes."""

import json
from pathlib import Path


MIB = 1024 * 1024
SECTOR_BYTES = 512
NOMINAL_4_GIB_SECTORS = 4 * 1024**3 // SECTOR_BYTES


def require(ok, label):
    if not ok:
        raise ValueError("volume layout: " + label)


def verify(parameters: dict) -> dict:
    fdrv = parameters["FDRVPARA"]
    volumes = fdrv["volumes"]
    require(
        [row["drive"] for row in volumes] == list("JABEFGHR"),
        "drive order",
    )
    require(fdrv["sector_bytes_for_comparison"] == SECTOR_BYTES, "sector size")

    rows = []
    previous_end = 0
    for row in volumes:
        start = row["start_sector"]
        sectors = row["sectors"]
        end = start + sectors
        require(start == previous_end, "contiguous ranges")
        require(start % 2048 == 0 and sectors % 2048 == 0, "1 MiB alignment")
        rows.append(
            {
                "drive": row["drive"],
                "start_mib": start * SECTOR_BYTES // MIB,
                "size_mib": sectors * SECTOR_BYTES // MIB,
                "end_mib": end * SECTOR_BYTES // MIB,
            }
        )
        previous_end = end

    require(previous_end == fdrv["end_sector_exclusive"], "published end")
    require(previous_end <= NOMINAL_4_GIB_SECTORS, "4 GiB comparison range")
    trailing_sectors = NOMINAL_4_GIB_SECTORS - previous_end

    capacity = fdrv["partpara_total_capacity_bytes"]
    require(capacity % SECTOR_BYTES == 0, "PARTPARA sector conversion")
    partpara_end = fdrv["partpara_start_sector"] + capacity // SECTOR_BYTES
    require(partpara_end == fdrv["partpara_end_sector_exclusive"], "PARTPARA end")
    require(partpara_end == volumes[0]["sectors"], "J and PARTPARA boundary")

    result = {
        "sector_bytes": SECTOR_BYTES,
        "alignment_sectors": 2048,
        "alignment_mib": 1,
        "contiguous": True,
        "rows": rows,
        "mapped_mib": previous_end * SECTOR_BYTES // MIB,
        "comparison_limit_mib": 4096,
        "trailing_mib_to_4gib": trailing_sectors * SECTOR_BYTES // MIB,
        "partpara_prefix_sectors": fdrv["partpara_start_sector"],
        "partpara_payload_sectors": capacity // SECTOR_BYTES,
        "partpara_end_sector": partpara_end,
        "scope": (
            "Derived only from published FDRVPARA and PARTPARA measurements. "
            "The 4 GiB endpoint is a comparison boundary, not a measured "
            "device capacity or physical partition table."
        ),
    }
    require(
        [row["size_mib"] for row in rows]
        == [840, 32, 32, 128, 64, 256, 328, 2048],
        "MiB sizes",
    )
    require(
        (result["mapped_mib"], result["trailing_mib_to_4gib"])
        == (3728, 368),
        "span",
    )
    return result


def main():
    path = Path("analysis/firmware-progress.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    print(json.dumps(verify(data["parameters"]), indent=2))


if __name__ == "__main__":
    main()
