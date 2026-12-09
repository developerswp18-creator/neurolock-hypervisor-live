import { stopDemo } from "./demo";
import { useStore } from "./store";

/**
 * Stage reset (hotkey R): put the room back to a clean state between judge runs.
 * Clears forensic scars, transient alerts and results, stops the Auto Judge Demo and returns the camera to the overview.
 * Deliberately NOT cleared: the audit chain (it is the evidence) and the backend immune registry.
 */
export function resetStage(): void {
  const st = useStore.getState();
  if (st.demo.active) stopDemo();
  st.setFocus(null);
  st.setPalette(false);
  st.setJudgeQr(false);
  st.setHoverLayer(null);
  st.clearScars();
  st.resetScene();
  st.setOmega({ status: "idle", result: null, visible: false });
  st.setInoVisible(false);
  useStore.setState({
    inoculation: null,
    interceptLog: [],
    firewallLog: [],
    hfReport: null,
    hfScanning: false,
    lastScan: null,
    scanning: false,
    running: false,
    runMode: null,
    error: null,
    steering: null,
    pulseAt: -1e9,
    shockAt: -1e9,
    shieldAt: -1e9,
    healAt: -1e9,
  });
  const at = performance.now();
  useStore.setState({ banner: { level: "safe", headline: "STAGE RESET", detail: "Scars, alerts and demo state cleared. Ready for the next judge." }, bannerAt: at });
  setTimeout(() => {
    if (useStore.getState().bannerAt === at) useStore.setState({ banner: null });
  }, 2600);
}
