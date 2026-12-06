#!/usr/bin/env python3
# Copyright 2026 Revetware LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Clear the pinned core install without evicting published API comparison baselines."""

from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET


def clear_pinned_core(core_pom, repository):
    project = ET.parse(core_pom).getroot()
    group = project.findtext("{*}groupId", "").strip()
    artifact = project.findtext("{*}artifactId", "").strip()
    version = project.findtext("{*}version", "").strip()
    if (group, artifact) != ("com.revetsec", "revetsec"):
        raise ValueError(f"{core_pom} must declare com.revetsec:revetsec")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", version):
        raise ValueError(f"{core_pom} must declare a literal, path-safe project version")

    artifact_dir = repository / "com" / "revetsec" / "revetsec"
    try:
        shutil.rmtree(artifact_dir / version)
    except FileNotFoundError:
        pass
    # Maven install writes this metadata. Central's separate metadata stays cached.
    (artifact_dir / "maven-metadata-local.xml").unlink(missing_ok=True)


if __name__ == "__main__":
    clear_pinned_core(Path("core/pom.xml"), Path.home() / ".m2/repository")
