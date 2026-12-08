import { useEffect } from "react";
import { MissionControl } from "./components/MissionControl";
import { ToastHud } from "./components/ToastHud";
import { useGuardStore } from "./store";

export default function App() {
  const mode = useGuardStore((s) => s.mode);
  const init = useGuardStore((s) => s.init);

  useEffect(() => {
    void init();
  }, [init]);

  return mode === "toast" ? <ToastHud /> : <MissionControl />;
}
