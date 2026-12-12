import { useEffect, useRef, useState, type DragEvent } from 'react';
import { FileCode2, FolderOpen, Upload } from 'lucide-react';
import { btnPrimary, btnSecondary, cx } from './ui';

interface Props {
  title: string;
  description: string;
  disabled?: boolean;
  onFiles: (files: FileList) => void;
  onDrop: (dt: DataTransfer) => void;
}

export function UploadZone({ title, description, disabled, onFiles, onDrop }: Props) {
  const fileRef = useRef<HTMLInputElement>(null);
  const folderRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    // Folder picking is a non-standard attribute React does not type.
    folderRef.current?.setAttribute('webkitdirectory', '');
    folderRef.current?.setAttribute('directory', '');
  }, []);

  const handleDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (!disabled && e.dataTransfer) onDrop(e.dataTransfer);
  };

  const pick = (input: HTMLInputElement | null) => input?.click();
  const onChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) onFiles(e.target.files);
    e.target.value = '';
  };

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
      className={cx(
        'rounded-md border-2 border-dashed p-gutter-lg sm:p-gutter-xl flex flex-col items-center text-center gap-gutter-md transition-colors duration-state-change',
        dragging ? 'border-primary bg-primary-container/40' : 'border-outline-variant bg-surface-container-low',
      )}
    >
      <span className="w-12 h-12 rounded-md bg-primary-container border border-primary/40 flex items-center justify-center text-primary">
        <Upload size={22} aria-hidden="true" />
      </span>
      <div className="flex flex-col gap-gutter-xs max-w-xl">
        <h2 className="font-title text-title-md text-on-surface">{title}</h2>
        <p className="font-body text-body-sm text-on-surface-variant">{description}</p>
      </div>
      <div className="flex flex-wrap justify-center gap-gutter-sm">
        <button type="button" className={btnPrimary} disabled={disabled} onClick={() => pick(folderRef.current)}>
          <FolderOpen size={16} aria-hidden="true" /> Choose folder
        </button>
        <button type="button" className={btnSecondary} disabled={disabled} onClick={() => pick(fileRef.current)}>
          <FileCode2 size={16} aria-hidden="true" /> Choose files
        </button>
      </div>
      <p className="font-mono text-mono-sm text-on-surface-variant">or drag and drop here · JS / TS / Python · .env · JSON · YAML · SQL · templates</p>
      <input ref={fileRef} type="file" multiple className="sr-only" tabIndex={-1} aria-hidden="true" onChange={onChange} />
      <input
        ref={folderRef}
        type="file"
        multiple
        className="sr-only"
        tabIndex={-1}
        aria-hidden="true"
        onChange={onChange}
      />
    </div>
  );
}
