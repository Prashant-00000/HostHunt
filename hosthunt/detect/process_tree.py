"""Process tree reconstruction from Sysmon ProcessGuid / ParentProcessGuid."""

from __future__ import annotations

import ntpath
from dataclasses import dataclass

from hosthunt.models import NormalizedEvent


def _basename(image_path: str | None) -> str:
    if not image_path:
        return "unknown"
    return ntpath.basename(image_path) or image_path


@dataclass
class ProcessNode:
    host: str
    process_guid: str
    parent_process_guid: str | None
    image: str | None
    parent_image: str | None
    command_line: str | None
    user: str | None
    timestamp: str


class ProcessTree:
    """In-memory index of Sysmon processes for parent/child ancestry reconstruction."""

    def __init__(self, events: list[NormalizedEvent]) -> None:
        self._nodes: dict[tuple[str, str], ProcessNode] = {}
        self._by_guid: dict[str, ProcessNode] = {}

        # Prefer Event ID 1 (ProcessCreate) because it holds ParentProcessGuid & ParentImage
        ordered = sorted(events, key=lambda e: (0 if e.event_id == 1 else 1, e.timestamp))
        for ev in ordered:
            if not ev.process_guid:
                continue
            key = (ev.host.lower(), ev.process_guid.lower())
            existing = self._nodes.get(key)
            if existing is None:
                node = ProcessNode(
                    host=ev.host,
                    process_guid=ev.process_guid,
                    parent_process_guid=ev.parent_process_guid,
                    image=ev.image,
                    parent_image=ev.parent_image,
                    command_line=ev.command_line,
                    user=ev.user,
                    timestamp=ev.timestamp,
                )
                self._nodes[key] = node
                self._by_guid.setdefault(ev.process_guid.lower(), node)
            else:
                # Backfill missing parent metadata if an earlier non-EID1 event created the node
                if not existing.parent_process_guid and ev.parent_process_guid:
                    existing.parent_process_guid = ev.parent_process_guid
                if not existing.parent_image and ev.parent_image:
                    existing.parent_image = ev.parent_image
                if not existing.image and ev.image:
                    existing.image = ev.image
                if not existing.command_line and ev.command_line:
                    existing.command_line = ev.command_line

    def _lookup(self, host: str | None, guid: str | None) -> ProcessNode | None:
        if not guid:
            return None
        if host:
            node = self._nodes.get((host.lower(), guid.lower()))
            if node:
                return node
        return self._by_guid.get(guid.lower())

    def get_ancestry_nodes(self, event: NormalizedEvent) -> list[ProcessNode]:
        """Return ordered nodes from root ancestor down to the event's process."""
        chain: list[ProcessNode] = []
        visited: set[str] = set()

        cur_guid = event.process_guid
        while cur_guid:
            guid_key = cur_guid.lower()
            if guid_key in visited:
                break
            visited.add(guid_key)

            node = self._lookup(event.host, cur_guid)
            if node is None:
                break
            chain.append(node)
            cur_guid = node.parent_process_guid

        chain.reverse()
        return chain

    def get_ancestry_names(self, event: NormalizedEvent) -> list[str]:
        """Return process image basenames from root down to the event's process."""
        nodes = self.get_ancestry_nodes(event)
        if not nodes:
            names: list[str] = []
            if event.parent_image:
                names.append(_basename(event.parent_image))
            if event.image:
                names.append(_basename(event.image))
            elif event.target_image:
                names.append(_basename(event.target_image))
            return names or ["unknown"]

        names = [_basename(n.image) for n in nodes]
        root = nodes[0]
        if root.parent_image:
            parent_name = _basename(root.parent_image)
            if parent_name and parent_name.lower() != names[0].lower() or parent_name and len(names) == 1 and root.parent_process_guid:
                names.insert(0, parent_name)
        return names

    def get_root_key(self, event: NormalizedEvent) -> str:
        """Return a stable root identifier for grouping alerts in the same process tree."""
        nodes = self.get_ancestry_nodes(event)
        if nodes:
            root = nodes[0]
            if root.parent_process_guid:
                return root.parent_process_guid.lower()
            return root.process_guid.lower()
        if event.parent_process_guid:
            return event.parent_process_guid.lower()
        if event.process_guid:
            return event.process_guid.lower()
        return _basename(event.image).lower()
