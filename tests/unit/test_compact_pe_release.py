"""Keep the verified native compact-PE repair in the release build."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_release_compiles_versioned_patch_before_maven_base_install():
    docker = (ROOT / 'docker/Dockerfile').read_text()
    patch = ROOT / 'patches/ghidra-12.1.3/java-compact-pe-raw-offset.patch'
    builder = (ROOT / 'docker/patch-compact-pe.sh').read_text()
    assert patch.is_file()
    assert 'application.version=12.1.3' in builder
    assert 'Base-src.zip' in builder and 'javac -proc:none --release 21' in builder
    assert docker.index('java-compact-pe-raw-offset.patch') < docker.index('-DartifactId=Base')
    assert docker.index('mv /tmp/Base-compact-pe.jar') < docker.index('# Stage 2: Runtime')


def test_release_requires_actual_native_compact_pe_smoke():
    docker = (ROOT / 'docker/Dockerfile').read_text()
    assert 'COPY docker/CompactPeSmoke.java /app/firmware-smoke/CompactPeSmoke.java' in docker
    assert '-postScript CompactPeSmoke.java' in docker
    assert "grep -Fq 'CompactPeSmoke.java> COMPACT_PE_SMOKE_PASS'" in docker
    assert docker.index('USER 1000:1000') < docker.index('-postScript CompactPeSmoke.java')
