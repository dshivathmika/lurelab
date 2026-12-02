"""Generate Kibana 8.15.5 Saved Objects NDJSON for HoneyTrap SOC Dashboard."""

from __future__ import annotations

import json
from pathlib import Path

DATA_VIEW_ID = "honeytrap-events-dataview"


def make_search_source(query: str = "", filter_list: list | None = None) -> str:
    return json.dumps(
        {
            "query": {"query": query, "language": "kuery"},
            "filter": filter_list or [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
        }
    )


def make_vis(
    obj_id: str,
    title: str,
    vis_type: str,
    params: dict,
    aggs: list,
    query: str = "",
) -> dict:
    vis_state = {
        "title": title,
        "type": vis_type,
        "aggs": aggs,
        "params": params,
    }
    return {
        "id": obj_id,
        "type": "visualization",
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source(query)},
        },
        "references": [
            {
                "id": DATA_VIEW_ID,
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
            }
        ],
    }


def build_objects() -> list[dict]:
    objects = []

    # 1. Index Pattern / Data View with clickable URL formatter for session_replay_url
    field_format_map = {
        "session_replay_url": {
            "id": "url",
            "params": {"labelTemplate": "Replay Session", "openLinkInCurrentTab": False},
        }
    }
    objects.append(
        {
            "id": DATA_VIEW_ID,
            "type": "index-pattern",
            "attributes": {
                "title": "honeytrap-events*",
                "name": "HoneyTrap Events",
                "timeFieldName": "@timestamp",
                "fieldFormatMap": json.dumps(field_format_map),
            },
            "references": [],
        }
    )

    # 2. Attempts Over Time (Histogram split by honeypot)
    objects.append(
        make_vis(
            "viz-attempts-over-time",
            "Attack Attempts Over Time",
            "histogram",
            {
                "type": "histogram",
                "grid": {"categoryLines": False},
                "categoryAxes": [
                    {
                        "id": "CategoryAxis-1",
                        "type": "category",
                        "position": "bottom",
                        "show": True,
                        "labels": {"show": True, "truncate": 100},
                    }
                ],
                "valueAxes": [
                    {
                        "id": "ValueAxis-1",
                        "name": "LeftAxis-1",
                        "type": "value",
                        "position": "left",
                        "show": True,
                        "labels": {"show": True},
                    }
                ],
                "seriesParams": [
                    {
                        "show": True,
                        "type": "histogram",
                        "mode": "stacked",
                        "data": {"label": "Events", "id": "1"},
                        "valueAxis": "ValueAxis-1",
                    }
                ],
                "addTooltip": True,
                "addLegend": True,
                "legendPosition": "right",
            },
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "date_histogram",
                    "params": {"field": "@timestamp", "interval": "auto", "min_doc_count": 1},
                    "schema": "segment",
                },
                {
                    "id": "3",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "honeypot", "size": 5, "order": "desc", "orderBy": "1"},
                    "schema": "group",
                },
            ],
        )
    )

    # 3. Top Usernames
    objects.append(
        make_vis(
            "viz-top-usernames",
            "Top Attempted Usernames",
            "horizontal_bar",
            {"type": "horizontal_bar", "addTooltip": True, "addLegend": False},
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "username", "size": 10, "order": "desc", "orderBy": "1"},
                    "schema": "segment",
                },
            ],
        )
    )

    # 4. Top Passwords
    objects.append(
        make_vis(
            "viz-top-passwords",
            "Top Attempted Passwords",
            "horizontal_bar",
            {"type": "horizontal_bar", "addTooltip": True, "addLegend": False},
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "password", "size": 10, "order": "desc", "orderBy": "1"},
                    "schema": "segment",
                },
            ],
        )
    )

    # 5. Top Attacker ASNs
    objects.append(
        make_vis(
            "viz-top-asns",
            "Top Attacker ASNs",
            "horizontal_bar",
            {"type": "horizontal_bar", "addTooltip": True, "addLegend": False},
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "asn", "size": 10, "order": "desc", "orderBy": "1"},
                    "schema": "segment",
                },
            ],
        )
    )

    # 6. Top Source Countries (Table)
    objects.append(
        make_vis(
            "viz-top-countries",
            "Top Source Countries",
            "table",
            {"perPage": 10, "showPartialRows": False, "showTotal": True, "totalFunc": "sum"},
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "country", "size": 15, "order": "desc", "orderBy": "1"},
                    "schema": "bucket",
                },
            ],
        )
    )

    # 7. Commands Executed (Table)
    objects.append(
        make_vis(
            "viz-commands-executed",
            "Top Commands Executed",
            "table",
            {"perPage": 10, "showPartialRows": False, "showTotal": False},
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "command.keyword", "size": 15, "order": "desc", "orderBy": "1"},
                    "schema": "bucket",
                },
            ],
        )
    )

    # 8. MITRE ATT&CK Techniques
    objects.append(
        make_vis(
            "viz-mitre-techniques",
            "MITRE ATT&CK Techniques Observed",
            "pie",
            {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True},
            [
                {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
                {
                    "id": "2",
                    "enabled": True,
                    "type": "terms",
                    "params": {"field": "mitre_technique_names", "size": 10, "order": "desc", "orderBy": "1"},
                    "schema": "segment",
                },
            ],
        )
    )

    # 9. Attacker GeoIP World Map (Kibana 8 Maps saved object)
    layer_list = [
        {
            "id": "ems-basemap",
            "label": "Basemap",
            "visible": True,
            "type": "EMS_VECTOR_TILE",
            "sourceDescriptor": {"type": "EMS_TMS", "isAutoSelect": True},
            "minZoom": 0,
            "maxZoom": 24,
        },
        {
            "id": "attacker-geo-grid",
            "label": "Attacker Locations",
            "visible": True,
            "type": "VECTOR",
            "sourceDescriptor": {
                "type": "ES_GEO_GRID",
                "id": "ref-dataview-map",
                "indexPatternRefName": "layer_0_index_pattern",
                "geoField": "geoip.location",
                "metrics": [{"type": "count", "label": "Events"}],
                "requestType": "point",
                "resolution": "COARSE",
                "applyGlobalQuery": True,
                "applyGlobalTime": True,
            },
            "style": {
                "type": "VECTOR",
                "properties": {
                    "fillColor": {"type": "STATIC", "options": {"color": "#E7664C"}},
                    "lineColor": {"type": "STATIC", "options": {"color": "#FFFFFF"}},
                    "lineWidth": {"type": "STATIC", "options": {"size": 1}},
                    "symbolSize": {
                        "type": "DYNAMIC",
                        "options": {"minSize": 6, "maxSize": 22, "property": "count"},
                    },
                },
            },
        },
    ]
    map_state = {
        "zoom": 1.6,
        "center": {"lon": 10.0, "lat": 25.0},
        "timeFilters": {"from": "now-24h", "to": "now"},
        "refreshConfig": {"isPaused": False, "interval": 10000},
    }
    objects.append(
        {
            "id": "viz-attacker-map",
            "type": "map",
            "attributes": {
                "title": "Attacker Source GeoIP Map",
                "description": "Geographic origin of observed SSH, Telnet, and HTTP attacks",
                "layerListJSON": json.dumps(layer_list),
                "mapStateJSON": json.dumps(map_state),
                "uiStateJSON": "{}",
            },
            "references": [
                {"id": DATA_VIEW_ID, "name": "layer_0_index_pattern", "type": "index-pattern"}
            ],
        }
    )

    # 10. Session Replay Links (Saved Search)
    objects.append(
        {
            "id": "search-session-replays",
            "type": "search",
            "attributes": {
                "title": "SSH/Telnet Session Replay Links",
                "description": "Interactive sessions with replay URLs",
                "columns": [
                    "@timestamp",
                    "honeypot",
                    "src_ip",
                    "session_id",
                    "username",
                    "command.keyword",
                    "detections.session_actor",
                    "session_replay_url",
                ],
                "sort": [["@timestamp", "desc"]],
                "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source("session_id: *")},
            },
            "references": [
                {
                    "id": DATA_VIEW_ID,
                    "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    "type": "index-pattern",
                }
            ],
        }
    )

    # 11. Live Event Feed (Saved Search)
    objects.append(
        {
            "id": "search-live-feed",
            "type": "search",
            "attributes": {
                "title": "Live Enriched Event Feed",
                "description": "Normalized stream across Cowrie and HTTP honeypots",
                "columns": [
                    "@timestamp",
                    "honeypot",
                    "src_ip",
                    "event_type",
                    "country",
                    "asn",
                    "reputation.level",
                    "detections.patterns",
                    "mitre_technique_names",
                ],
                "sort": [["@timestamp", "desc"]],
                "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source("")},
            },
            "references": [
                {
                    "id": DATA_VIEW_ID,
                    "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    "type": "index-pattern",
                }
            ],
        }
    )

    # 12. HoneyTrap SOC Dashboard
    panels = [
        {"panelIndex": "1", "gridData": {"x": 0, "y": 0, "w": 24, "h": 12, "i": "1"}, "panelRefName": "panel_0"},
        {"panelIndex": "2", "gridData": {"x": 24, "y": 0, "w": 24, "h": 12, "i": "2"}, "panelRefName": "panel_1"},
        {"panelIndex": "3", "gridData": {"x": 0, "y": 12, "w": 16, "h": 11, "i": "3"}, "panelRefName": "panel_2"},
        {"panelIndex": "4", "gridData": {"x": 16, "y": 12, "w": 16, "h": 11, "i": "4"}, "panelRefName": "panel_3"},
        {"panelIndex": "5", "gridData": {"x": 32, "y": 12, "w": 16, "h": 11, "i": "5"}, "panelRefName": "panel_4"},
        {"panelIndex": "6", "gridData": {"x": 0, "y": 23, "w": 16, "h": 12, "i": "6"}, "panelRefName": "panel_5"},
        {"panelIndex": "7", "gridData": {"x": 16, "y": 23, "w": 16, "h": 12, "i": "7"}, "panelRefName": "panel_6"},
        {"panelIndex": "8", "gridData": {"x": 32, "y": 23, "w": 16, "h": 12, "i": "8"}, "panelRefName": "panel_7"},
        {"panelIndex": "9", "gridData": {"x": 0, "y": 35, "w": 24, "h": 14, "i": "9"}, "panelRefName": "panel_8"},
        {"panelIndex": "10", "gridData": {"x": 24, "y": 35, "w": 24, "h": 14, "i": "10"}, "panelRefName": "panel_9"},
    ]
    panel_refs = [
        {"id": "viz-attempts-over-time", "name": "panel_0", "type": "visualization"},
        {"id": "viz-attacker-map", "name": "panel_1", "type": "map"},
        {"id": "viz-top-usernames", "name": "panel_2", "type": "visualization"},
        {"id": "viz-top-passwords", "name": "panel_3", "type": "visualization"},
        {"id": "viz-top-asns", "name": "panel_4", "type": "visualization"},
        {"id": "viz-top-countries", "name": "panel_5", "type": "visualization"},
        {"id": "viz-commands-executed", "name": "panel_6", "type": "visualization"},
        {"id": "viz-mitre-techniques", "name": "panel_7", "type": "visualization"},
        {"id": "search-session-replays", "name": "panel_8", "type": "search"},
        {"id": "search-live-feed", "name": "panel_9", "type": "search"},
    ]
    objects.append(
        {
            "id": "honeytrap-soc-dashboard",
            "type": "dashboard",
            "attributes": {
                "title": "HoneyTrap Threat Intelligence SOC",
                "description": "Automated honeypot telemetry, MITRE ATT&CK mapping, GeoIP, and session replays",
                "panelsJSON": json.dumps(panels),
                "optionsJSON": json.dumps({"useMargins": True, "syncColors": True, "hidePanelTitles": False}),
                "timeRestore": True,
                "timeTo": "now",
                "timeFrom": "now-24h",
                "refreshInterval": {"pause": False, "value": 10000},
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
            },
            "references": panel_refs,
        }
    )

    return objects


if __name__ == "__main__":
    out_path = Path(__file__).resolve().parent.parent / "kibana" / "dashboard.ndjson"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    objs = build_objects()
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for obj in objs:
            fh.write(json.dumps(obj, separators=(",", ":")) + "\n")
    print(f"Wrote {len(objs)} Kibana saved objects to {out_path}")
