import win32evtlog
from state.state_manager import load_state, save_state

MAX_EVENTS_PER_POLL = 100  # Prevents flooding after long downtime


def read_events(channel):
    state = load_state()
    last_record = state.get(channel, 0)
    is_first_run = channel not in state or not last_record or last_record <= 0

    server = "localhost"
    handle = None

    try:
        handle = win32evtlog.OpenEventLog(server, channel)
    except Exception as e:
        print(f"[Windows Events Error] Cannot open channel '{channel}': {e}")
        return []

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    new_events = []
    highest_record = last_record

    try:
        # First run on a new agent: jump straight to latest event (skip old history)
        if is_first_run:
            records = win32evtlog.ReadEventLog(handle, flags, 0)
            if records:
                latest_record = records[0].RecordNumber
                save_state(channel, latest_record)
                print(
                    f"[Windows Events] Initialized '{channel}' baseline at Record #{latest_record} "
                    f"(skipping historical logs)."
                )
            return []

        while len(new_events) < MAX_EVENTS_PER_POLL:
            records = win32evtlog.ReadEventLog(handle, flags, 0)
            if not records:
                break

            # Detect if Windows Event Log was cleared (record numbers reset)
            if not new_events and records[0].RecordNumber < last_record:
                latest_record = records[0].RecordNumber
                save_state(channel, latest_record)
                print(
                    f"[Windows Events] '{channel}' log was cleared/reset. "
                    f"Reset baseline to Record #{latest_record}."
                )
                return []

            stop = False
            for event in records:
                record = event.RecordNumber

                if record <= last_record:
                    stop = True
                    break

                if record > highest_record:
                    highest_record = record

                new_events.append(event)

                if len(new_events) >= MAX_EVENTS_PER_POLL:
                    stop = True
                    break

            if stop:
                break

    except Exception as e:
        print(f"[Windows Events Error] Failed reading '{channel}': {e}")
    finally:
        if handle:
            win32evtlog.CloseEventLog(handle)

    if highest_record > last_record:
        save_state(channel, highest_record)

    new_events.reverse()
    return new_events