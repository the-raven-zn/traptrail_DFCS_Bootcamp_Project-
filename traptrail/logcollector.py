"""Live Windows Security log collector via wevtapi.dll (pywin32)."""
import xml.etree.ElementTree as ET
from traptrail.detector import detect

WATCH_QUERY = (
    "*[System[(EventID=4625 or EventID=4648 or EventID=4776 "
    "or EventID=4720 or EventID=4722 or EventID=4723 or EventID=4724 "
    "or EventID=4732 or EventID=1102 or EventID=4719)]]"
)

def parse_event_xml(xml_str: str) -> dict:
    root = ET.fromstring(xml_str)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    sys_el = root.find("e:System", ns)
    eid = int(sys_el.findtext("e:EventID", "0", ns))
    tc = sys_el.find("e:TimeCreated", ns)
    time_str = tc.attrib.get("SystemTime", "") if tc is not None else ""

    data = {}
    event_data = root.find("e:EventData", ns)
    if event_data is not None:
        for d in event_data.findall("e:Data", ns):
            name = d.attrib.get("Name")
            if name:
                data[name] = d.text or ""
    else:
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            if el.text and el.text.strip():
                data[tag] = el.text.strip()

    account = data.get("TargetUserName") or data.get("SubjectUserName") or "unknown"
    source = data.get("IpAddress") or data.get("WorkstationName") or data.get("Workstation") or "local"
    result = "tamper" if eid in (1102, 4719) else ("failure" if eid == 4625 else "change")
    return {
        "time": time_str,
        "event_id": eid,
        "account": account,
        "source": source,
        "result": result,
        "logon_id": data.get("TargetLogonId") or data.get("SubjectLogonId"),
        "process": data.get("ProcessName"),
        "raw": data,
    }

def watch_security(on_alert=None):
    import time
    import win32evtlog

    def _callback(action, _ctx, event):
        if action == win32evtlog.EvtSubscribeActionDeliver:
            xml = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
            ev = parse_event_xml(xml)
            hits = detect([ev])
            if hits and on_alert:
                on_alert(ev, hits[0])
        return 0

    sub = win32evtlog.EvtSubscribe(
        "Security",
        win32evtlog.EvtSubscribeToFutureEvents,
        Query=WATCH_QUERY,
        Callback=_callback,
    )
    print("[watch] Listening on Windows Security log (wevtapi.dll)... Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[watch] Stopped.")
    return sub