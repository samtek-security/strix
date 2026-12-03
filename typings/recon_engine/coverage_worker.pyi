from os import PathLike

async def run_authz_worker(
    scan_id: str,
    run_dir: str | PathLike[str],
    target_url: str = ...,
    coverage_context: object = ...,
) -> None: ...
