import { useRef, useState } from "react";
import { SAMPLE_SETS } from "../samples";

interface Props {
  onFiles: (files: File[]) => void;
  onSample: (setId: string) => void;
  compact?: boolean;
}

export function Loader({ onFiles, onSample, compact }: Props) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <div
      className={`loader${over ? " over" : ""}${compact ? " compact" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        onFiles([...e.dataTransfer.files]);
      }}
    >
      {!compact && (
        <>
          <h2>Open OSCAL JSON files</h2>
          <p className="muted">
            Drop a catalog, profile, SSP, assessment results or POA&amp;M here, or several at once. Files are read in this
            browser tab and are never uploaded.
          </p>
        </>
      )}
      <div className="loader-actions">
        <button type="button" className="primary" onClick={() => input.current?.click()}>
          {compact ? "Add files" : "Choose files"}
        </button>
        {SAMPLE_SETS.map((s) => (
          <button type="button" key={s.id} onClick={() => onSample(s.id)} title={s.note}>
            Load {s.label}
          </button>
        ))}
      </div>
      <input
        ref={input}
        type="file"
        accept=".json,application/json"
        multiple
        hidden
        onChange={(e) => {
          onFiles([...(e.target.files ?? [])]);
          e.target.value = "";
        }}
      />
    </div>
  );
}
