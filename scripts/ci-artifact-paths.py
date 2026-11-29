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

"""Print the two artifact paths for the adapter workflow's sibling checkouts."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

for variable, directory in (("CORE_JAR", "core"), ("ADAPTER_JAR", "adapter")):
    project = Path(directory)
    pom = ET.parse(project / "pom.xml").getroot()
    artifact = pom.findtext("{*}artifactId", "")
    version = pom.findtext("{*}version", "")
    if not re.fullmatch(r"revetsec(?:-servlet-(?:jakarta|javax))?", artifact):
        raise ValueError(f"Unexpected artifact in {project}/pom.xml")
    if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+(?:-SNAPSHOT)?", version):
        raise ValueError(f"Expected a literal project version in {project}/pom.xml")
    print(f"{variable}={project}/target/{artifact}-{version}.jar")
