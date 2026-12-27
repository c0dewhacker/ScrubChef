import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import logo from './logo.svg'
declare const __APP_VERSION__: string;
import {
  DndContext,
  closestCenter,
  KeyboardSensor,
  PointerSensor,
  useSensor,
  useSensors,
  type DragEndEvent
} from '@dnd-kit/core';
import {
  arrayMove,
  SortableContext,
  sortableKeyboardCoordinates,
  verticalListSortingStrategy,
} from '@dnd-kit/sortable';
import { PipelineStep } from './components/PipelineStep';
import { generateMappingSidecar } from './utils/sidecarGenerator';
import { serializePipeline, parsePipeline } from './utils/pipelineSerializer';
import { Token } from './components/Token';
import { DiffView } from './components/DiffView';
import { Download, Upload, LayoutTemplate, Trash2, Shield, HelpCircle, X } from 'lucide-react';
import { EXAMPLE_RECIPES } from './data/exampleRecipes';
import { AVAILABLE_OPERATIONS, defaultConfigFor, engineTypeFor } from './data/operations';
import EngineWorker from './utils/engineWorker?worker&inline';
import { EMPTY_CANONICAL_MAP } from './types/pipeline';
import type {
  CanonicalEntry, CanonicalMap, ExemptSpan, PipelineConfig, Step, StepIssue, StepSettings, WorkerResponse,
} from './types/pipeline';
import { newStepId } from './utils/stepId';
import { normaliseCsvFields } from './utils/normaliseConfig';
import { splitTokens } from './utils/tokenText';
import { exportBlocker } from './utils/exportGuard';

export type { Step } from './types/pipeline';

/** What a pipeline run was started with. */
interface Run {
  input: string;
  steps: Step[];
}

function App() {
  const [input, setInput] = useState('')
  const [fileName, setFileName] = useState<string | null>(null)
  const [output, setOutput] = useState('')
  const [highlightedToken, setHighlightedToken] = useState<string | null>(null)
  const [steps, setSteps] = useState<Step[]>([])
  const [canonicalMap, setCanonicalMap] = useState<CanonicalMap>(EMPTY_CANONICAL_MAP)
  const [exemptSpans, setExemptSpans] = useState<ExemptSpan[]>([])
  const [issues, setIssues] = useState<StepIssue[]>([])
  const [engineError, setEngineError] = useState<string | null>(null)
  // The run that `output` came from. Compared with the current input and steps to tell whether
  // the output on screen is up to date.
  const [finishedRun, setFinishedRun] = useState<Run | null>(null)

  const [selectedStepId, setSelectedStepId] = useState<string | null>(null);
  const selectedStepIdRef = useRef<string | null>(null);
  const [operationSearch, setOperationSearch] = useState('');
  const [recipeError, setRecipeError] = useState<string | null>(null);
  const [diffOriginal, setDiffOriginal] = useState('');
  const [diffModified, setDiffModified] = useState('');
  const [showTemplates, setShowTemplates] = useState(false);
  const [showAboutModal, setShowAboutModal] = useState(true);
  const [leftWidth, setLeftWidth] = useState(320);
  const [rightWidth, setRightWidth] = useState(450); // Increased from 320 to 450
  const [inputHeight, setInputHeight] = useState(400); // Default height for top panel
  const [isResizingLeft, setIsResizingLeft] = useState(false);
  const [isResizingRight, setIsResizingRight] = useState(false);
  const [isResizingCenter, setIsResizingCenter] = useState(false);

  // Drag state for robust resizing
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const [startDims, setStartDims] = useState({ left: 0, right: 0, input: 0 });

  // Steps can disappear while one is being inspected, by clearing or replacing the pipeline.
  const inspectedStep = steps.find(s => s.id === selectedStepId);

  // Keep a ref in sync so the worker's stale closure always reads the current value.
  useEffect(() => { selectedStepIdRef.current = selectedStepId; }, [selectedStepId]);

  const isCurrent = finishedRun?.input === input && finishedRun.steps === steps;
  const exportBlockedBy = exportBlocker({ input, steps, issues, engineError, isCurrent });

  // O(1) lookup by token id — avoids O(n) Object.values().find() per token render.
  const canonicalMapById = useMemo(() => {
    const map = new Map<string, CanonicalEntry>();
    Object.values(canonicalMap.canonical ?? {}).forEach((entry) => { map.set(entry.id, entry); });
    return map;
  }, [canonicalMap]);

  // Occurrences summed per engine type, so the pipeline list is O(entries) instead of
  // re-scanning the whole canonical map once per rendered step.
  const matchCountsByType = useMemo(() => {
    const counts = new Map<string, number>();
    Object.values(canonicalMap.canonical ?? {}).forEach((entry) => {
      counts.set(entry.type, (counts.get(entry.type) ?? 0) + (entry.occurrences || 0));
    });
    return counts;
  }, [canonicalMap]);

  const issueByStep = useMemo(() => new Map(issues.map((issue) => [issue.step_id, issue])), [issues]);

  const totalRedactions = useMemo(
    () => Object.values(canonicalMap.canonical ?? {}).reduce((acc, e) => acc + e.occurrences, 0),
    [canonicalMap]);

  const filteredOperations = useMemo(() =>
    operationSearch
      ? AVAILABLE_OPERATIONS.filter(op =>
          op.name.toLowerCase().includes(operationSearch.toLowerCase()) ||
          op.category.toLowerCase().includes(operationSearch.toLowerCase()))
      : AVAILABLE_OPERATIONS,
    [operationSearch]);

  // The run the worker is on, and the newest one waiting for it.
  const activeRun = useRef<Run | null>(null);
  const nextRun = useRef<Run | null>(null);
  const isEngineReady = useRef(false);

  const sensors = useSensors(
    useSensor(PointerSensor),
    useSensor(KeyboardSensor, {
      coordinateGetter: sortableKeyboardCoordinates,
    })
  );
  const workerRef = useRef<Worker | null>(null);

  const prepareConfig = (currentSteps: Step[]): PipelineConfig => ({
    version: 1,
    steps: currentSteps.filter(s => s.enabled).map(step => ({
      ...step,
      config: normaliseCsvFields(step.type, step.config),
    })),
  });

  const startRun = useCallback((run: Run) => {
    activeRun.current = run;
    workerRef.current?.postMessage({
      type: 'run',
      input: run.input,
      config: prepareConfig(run.steps),
      inspectStepId: selectedStepIdRef.current, // ref, so this callback is never stale
    });
  }, []);

  useEffect(() => {
    let worker: Worker;

    const clearResults = () => {
      setOutput('');
      setCanonicalMap(EMPTY_CANONICAL_MAP);
      setExemptSpans([]);
      setIssues([]);
      setDiffOriginal('');
      setDiffModified('');
    };

    // Sends whatever update was coalesced while the engine was busy. Runs after both
    // success and failure: skipping it on error used to strand the queued edit, leaving the
    // output permanently stale until the next keystroke.
    const finishRun = () => {
      setFinishedRun(activeRun.current);
      activeRun.current = null;
      const queued = nextRun.current;
      nextRun.current = null;
      if (queued) startRun(queued);
    };

    // A crash inside the engine leaves its memory locked, and every later run would fail with
    // it, so the worker is replaced. A queued edit is sent once the new one is ready.
    const recover = (error: string) => {
      console.error('Engine error:', error);
      worker.terminate();
      clearResults();
      setEngineError(error);
      setFinishedRun(activeRun.current);
      startWorker();
    };

    const startWorker = () => {
      worker = new EngineWorker();
      workerRef.current = worker;
      isEngineReady.current = false;
      activeRun.current = null;

      worker.onmessage = (e: MessageEvent<WorkerResponse>) => {
        const msg = e.data;

        if (msg.type === 'ready') {
          isEngineReady.current = true;
          const queued = nextRun.current;
          nextRun.current = null;
          if (queued) startRun(queued);
        } else if (msg.type === 'result') {
          setEngineError(null);
          setOutput(msg.output);
          setCanonicalMap(msg.map);
          setExemptSpans(msg.exemptSpans);
          setIssues(msg.issues);
          setDiffOriginal(msg.diffOriginal);
          setDiffModified(msg.diffModified);
          finishRun();
        } else if (isEngineReady.current) {
          recover(msg.error);
        } else {
          setEngineError(msg.error); // it could not start, so starting it again will not help
        }
      };

      worker.onerror = (event) => {
        const error = event.message || 'Unknown worker error';
        if (isEngineReady.current) recover(error);
        else setEngineError(error);
      };

      worker.postMessage({ type: 'init' });
    };

    startWorker();
    return () => worker.terminate();
  }, [startRun]);

  // `finishedRun` is deliberately not read here: a run that crashed the engine must not be
  // repeated until the input or the steps change.
  const requestedRun = useMemo<Run>(() => ({ input, steps }), [input, steps]);
  useEffect(() => {
    if (activeRun.current || !isEngineReady.current) {
      nextRun.current = requestedRun;
    } else {
      startRun(requestedRun);
    }
  }, [requestedRun, selectedStepId, startRun]);

  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      if (isResizingLeft) {
        e.preventDefault();
        const deltaX = e.clientX - dragStart.x;
        setLeftWidth(Math.max(200, Math.min(600, startDims.left + deltaX)));
      }
      if (isResizingRight) {
        e.preventDefault();
        const deltaX = dragStart.x - e.clientX; // Inverted for right side
        setRightWidth(Math.max(200, Math.min(600, startDims.right + deltaX)));
      }
      if (isResizingCenter) {
        e.preventDefault();
        const deltaY = e.clientY - dragStart.y;
        setInputHeight(Math.max(150, Math.min(800, startDims.input + deltaY)));
      }
    };

    const handleMouseUp = () => {
      setIsResizingLeft(false);
      setIsResizingRight(false);
      setIsResizingCenter(false);
    };

    if (isResizingLeft || isResizingRight || isResizingCenter) {
      document.addEventListener('mousemove', handleMouseMove);
      document.addEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = isResizingCenter ? 'row-resize' : 'col-resize';
      document.body.style.userSelect = 'none';
    } else {
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    }

    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
  }, [isResizingLeft, isResizingRight, isResizingCenter, dragStart, startDims]);

  const handleDragEnd = (event: DragEndEvent) => {
    const { active, over } = event;
    if (over && active.id !== over.id) {
      setSteps((items) => {
        const oldIndex = items.findIndex((i) => i.id === active.id);
        const newIndex = items.findIndex((i) => i.id === over.id);
        return arrayMove(items, oldIndex, newIndex);
      });
    }
  };

  const addStep = (type: string) => {
    // Date.now() alone collided when two steps were added in the same millisecond, which
    // produced duplicate React keys and broke drag-and-drop reordering.
    setSteps(prev => [...prev, { id: newStepId(), type, enabled: true, config: defaultConfigFor(type) }]);
  }

  const handleStepConfigChange = (id: string, newConfig: StepSettings) => {
    setSteps(prev => prev.map(s => s.id === id ? { ...s, config: newConfig } : s));
  };

  const handleLabelChange = (id: string, newLabel: string) => {
    setSteps(prev => prev.map(s => s.id === id ? { ...s, label: newLabel } : s));
  };

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    const file = e.dataTransfer.files[0];
    if (file) {
      const reader = new FileReader();
      reader.onload = (ev) => {
        setInput(ev.target?.result as string);
        setFileName(file.name);
      };
      reader.readAsText(file);
    }
  }, []);

  const handleExport = () => {
    if (exportBlockedBy) return;

    let baseName = 'scrubchef_output';
    if (fileName) {
      const lastDot = fileName.lastIndexOf('.');
      baseName = lastDot > 0 ? fileName.substring(0, lastDot) : fileName;
    }

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 19);

    // Download Redacted Output
    const redactedBlob = new Blob([output], { type: 'text/plain;charset=utf-8' });
    const redactedUrl = URL.createObjectURL(redactedBlob);
    const redactedLink = document.createElement('a');
    redactedLink.href = redactedUrl;
    redactedLink.download = `${baseName}_redacted_${timestamp}.txt`;
    redactedLink.style.display = 'none';
    document.body.appendChild(redactedLink);
    redactedLink.click();

    // Longer delay for Chrome compatibility (500ms instead of 100ms)
    setTimeout(() => {
      document.body.removeChild(redactedLink);
      URL.revokeObjectURL(redactedUrl);

      // Download Mapping Sidecar
      const sidecarHtml = generateMappingSidecar(canonicalMap, fileName || 'clipboard_input');
      const sidecarBlob = new Blob([sidecarHtml], { type: 'text/html;charset=utf-8' });
      const sidecarUrl = URL.createObjectURL(sidecarBlob);
      const sidecarLink = document.createElement('a');
      sidecarLink.href = sidecarUrl;
      sidecarLink.download = `${baseName}_mapping_${timestamp}.html`;
      sidecarLink.style.display = 'none';

      document.body.appendChild(sidecarLink);
      sidecarLink.click();

      setTimeout(() => {
        document.body.removeChild(sidecarLink);
        URL.revokeObjectURL(sidecarUrl);
      }, 100);
    }, 500);
  };

  const handleSaveRecipe = () => {
    const json = serializePipeline(steps);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `scrubchef_recipe_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const validatePipeline = (data: unknown): Step[] | null => {
    if (!data || typeof data !== 'object') return null;
    const raw = Array.isArray(data) ? data : (data as { steps?: unknown }).steps;
    if (!Array.isArray(raw)) return null;

    return raw
      .filter((step): step is Partial<Step> & { type: string } =>
        !!step && typeof step === 'object' && typeof step.type === 'string')
      .map(step => ({
        type: step.type,
        label: step.label,
        // Always regenerate: ids from a saved recipe can collide with ids already in use.
        id: newStepId(),
        enabled: step.enabled ?? true,
        config: step.config ?? {},
      }));
  };

  const handleLoadRecipe = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (e) => {
      const content = e.target?.result as string;
      try {
        const parsed = parsePipeline(content);
        const validatedSteps = validatePipeline(parsed);
        if (validatedSteps?.length) {
          setSteps(validatedSteps);
          setRecipeError(null);
        } else {
          setRecipeError('Invalid recipe structure — no usable steps found');
        }
      } catch {
        setRecipeError('Error parsing recipe file');
      }
    };
    reader.readAsText(file);
    // Reset input
    e.target.value = '';
  };

  const handleClear = () => {
    setInput('');
    setFileName(null);
  };

  const handleLoadExample = (recipeSteps: Step[]) => {
    const validated = validatePipeline(recipeSteps);
    if (!validated) return;
    setSteps(validated);
    setShowTemplates(false);
  };

  return (
    <div className="h-screen w-full flex flex-col bg-[#0f172a] text-[#e5e7eb] overflow-hidden">
      {/* Elegant Header */}
      <header className="h-16 bg-[#111827] backdrop-blur-xl border-b border-[#1f2937] flex items-center px-16 gap-8 shadow-2xl">
        <div className="flex items-center gap-4">
          <div className="w-10 h-10 bg-gradient-to-br from-blue-500 to-purple-600 rounded-2xl flex items-center justify-center text-white font-bold text-lg shadow-lg shadow-blue-500/20 transform hover:scale-105 transition-transform">
            SC
          </div>
          <div>
            <h1 className="text-xl font-black bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent tracking-tight">
              ScrubChef
            </h1>
            <p className="text-[10px] font-bold text-gray-500 uppercase tracking-widest opacity-80 mt-0.5">I Ain't Your Daddy</p>
          </div>
        </div>
        <div className="flex-1" />
        <div className="flex items-center gap-6 text-sm">
          {window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1' || window.location.protocol === 'file:' ? (
            <div className="flex items-center gap-2 px-4 py-2 bg-green-500/10 rounded-xl border border-green-500/20 text-green-400 font-bold text-[10px] uppercase tracking-wider animate-in fade-in duration-700">
              <Shield size={14} className="animate-pulse" />
              Local Safe Mode
            </div>
          ) : (
            <div className="flex items-center gap-2 px-4 py-2 bg-blue-500/10 rounded-xl border border-blue-500/20 text-blue-400 font-bold text-[10px] uppercase tracking-wider animate-in fade-in duration-700">
              <Shield size={14} className="animate-pulse" />
              Web Safe Mode
            </div>
          )}
          <button
            onClick={() => setShowAboutModal(true)}
            className="flex items-center gap-2 px-4 py-2 bg-white/5 hover:bg-white/10 rounded-xl border border-white/10 text-white/70 hover:text-white transition-all text-[10px] uppercase tracking-widest font-bold group"
          >
            <HelpCircle size={14} className="text-[#38bdf8] group-hover:rotate-12 transition-transform" />
            About
          </button>
          <a
            href={`https://github.com/c0dewhacker/ScrubChef/releases/download/v${__APP_VERSION__}/ScrubChef-${__APP_VERSION__}.html`}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-2 px-4 py-2 bg-[#38bdf8]/10 hover:bg-[#38bdf8]/20 rounded-xl border border-[#38bdf8]/20 text-[#38bdf8] hover:text-white transition-all text-[10px] uppercase tracking-widest font-bold group"
            title="Download portable HTML version"
          >
            <Download size={14} className="group-hover:-translate-y-0.5 transition-transform" />
            Download
          </a>
          <div className="flex items-center gap-2 px-4 py-2 bg-gray-800/50 rounded-xl border border-gray-700/50">
            <span className="text-gray-400">Redactions:</span>
            <span className="font-mono font-bold text-purple-400">{totalRedactions}</span>
          </div>
          {exemptSpans.length > 0 && (
            <div
              className="flex items-center gap-2 px-4 py-2 bg-[#10b981]/10 rounded-xl border border-[#10b981]/20"
              title="Values an allowlist or subnet exclusion kept on purpose. They are protected from every later step."
            >
              <span className="text-[#10b981]/70">Kept:</span>
              <span className="font-mono font-bold text-[#10b981]">{exemptSpans.length}</span>
            </div>
          )}
        </div>
        <button
          onClick={handleExport}
          disabled={exportBlockedBy !== null}
          title={exportBlockedBy ?? 'Download the redacted output and its mapping file'}
          className="px-6 py-2.5 bg-gradient-to-r from-blue-600 to-purple-600 enabled:hover:from-blue-500 enabled:hover:to-purple-500 rounded-xl text-sm font-semibold transition-all shadow-lg shadow-blue-500/25 enabled:hover:shadow-xl enabled:hover:shadow-blue-500/40 transform enabled:hover:scale-105 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          Export
        </button>
      </header>

      {/* Main Content Wrapper for Safe Margins */}
      <div className="flex-1 overflow-hidden px-6 pb-6 pt-4">
        <div className="h-full w-full flex overflow-hidden p-0 gap-0">
          {/* Left Sidebar - Operations */}
          <div
            style={{ width: leftWidth }}
            className="shrink-0 bg-[#111827] backdrop-blur-xl border border-[#1f2937] rounded-3xl flex flex-col shadow-2xl overflow-hidden relative"
          >
            <div className="p-6 border-b border-gray-700/50">
              <h2 className="text-[11px] font-black text-gray-300 uppercase tracking-[0.2em]">Operations</h2>
              <input
                type="text"
                placeholder="Search operations..."
                value={operationSearch}
                onChange={(e) => setOperationSearch(e.target.value)}
                className="w-full px-4 py-2.5 bg-[#0f172a] border border-[#1f2937] rounded-xl text-sm focus:outline-none focus:border-[#38bdf8] focus:ring-2 focus:ring-[#38bdf8]/20 transition-all placeholder:text-[#9ca3af]"
              />
            </div>
            <div className="flex-1 overflow-y-auto p-4 space-y-2">
              {filteredOperations.map((op) => (
                <button
                  key={op.type}
                  onClick={() => addStep(op.type)}
                  className="w-full text-left px-4 py-3 rounded-xl hover:bg-gray-700/30 transition-all group border border-transparent hover:border-gray-600/50"
                >
                  <div className="flex items-center gap-3">
                    <span className="text-2xl">{op.icon}</span>
                    <div className="flex-1">
                      <div className="font-medium text-sm group-hover:text-blue-400 transition-colors">{op.name}</div>
                      <div className="text-xs text-gray-500">{op.category}</div>
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </div>

          {/* Left Resize Handle */}
          <div
            className="w-4 hover:w-4 flex items-center justify-center cursor-col-resize z-10 group transition-all"
            onMouseDown={(e) => {
              setIsResizingLeft(true);
              setDragStart({ x: e.clientX, y: e.clientY });
              setStartDims({ left: leftWidth, right: rightWidth, input: inputHeight });
            }}
          >
            <div className="w-1 h-8 bg-gray-600/20 rounded-full group-hover:bg-[#38bdf8] transition-colors" />
          </div>

          {/* Center - Input/Output */}
          <div className="flex-1 flex flex-col gap-0 min-w-0">
            {/* Input */}
            <div
              style={{ height: inputHeight }}
              onDrop={handleDrop}
              onDragOver={(e) => e.preventDefault()}
              className="shrink-0 flex flex-col bg-gray-800/40 backdrop-blur-xl border border-gray-700/50 rounded-3xl overflow-hidden shadow-2xl relative"
            >
              <div className="h-16 bg-gray-900/50 border-b border-gray-700/50 flex items-center px-10 text-[11px] font-black text-gray-300 uppercase tracking-[0.2em]">
                <div className="flex items-center gap-4">
                  <span className="w-2 h-2 bg-green-500 rounded-full animate-pulse"></span>
                  <span>Input Stream</span>
                  {fileName && <span className="ml-2 text-[10px] bg-gray-700/50 px-2 py-0.5 rounded text-gray-400 font-mono">{fileName}</span>}
                </div>
                <div className="ml-auto">
                  {input && (
                    <button
                      onClick={handleClear}
                      className="p-1.5 text-[#9ca3af] hover:text-[#ef4444] hover:bg-[#ef4444]/10 rounded-lg transition-all"
                      title="Clear Input"
                    >
                      <Trash2 size={16} />
                    </button>
                  )}
                </div>
              </div>
              <div className="flex-1 relative flex flex-col">
                <textarea
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  className="flex-1 bg-transparent p-6 font-mono text-sm resize-none focus:outline-none text-gray-300 placeholder:text-transparent z-10"
                  spellCheck={false}
                />

                {!input && (
                  <div className="absolute inset-0 flex items-center justify-center pointer-events-none z-20">
                    <div className="pointer-events-auto text-center space-y-6 animate-in fade-in zoom-in duration-300">
                      <div className="text-[#9ca3af] text-sm font-medium tracking-wide">
                        Paste content anytime or...
                      </div>

                      <label className="relative flex flex-col items-center gap-4 px-10 py-8 bg-[#1f2937]/50 hover:bg-[#1f2937]/80 backdrop-blur-sm border border-[#38bdf8]/20 hover:border-[#38bdf8]/60 rounded-2xl cursor-pointer transition-all duration-300 group shadow-2xl hover:shadow-[#38bdf8]/20">
                        <div className="p-4 bg-[#38bdf8]/10 rounded-full group-hover:scale-110 transition-transform duration-300 ring-1 ring-[#38bdf8]/30">
                          <Upload size={24} className="text-[#38bdf8]" />
                        </div>
                        <div className="space-y-1">
                          <span className="block text-base font-bold text-white tracking-wide">Upload File</span>
                          <span className="block text-[10px] text-[#9ca3af] uppercase tracking-wider font-semibold">.txt .log .json .yaml</span>
                        </div>
                        <input
                          type="file"
                          className="hidden"
                          accept=".txt,.log,.json,.yaml,.yml"
                          onChange={(e) => {
                            const file = e.target.files?.[0];
                            if (file) {
                              const reader = new FileReader();
                              reader.onload = (ev) => {
                                setInput(ev.target?.result as string);
                                setFileName(file.name);
                              };
                              reader.readAsText(file);
                            }
                            e.target.value = '';
                          }}
                        />
                      </label>
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Horizontal Resize Handle */}
            <div
              className="h-4 hover:h-4 flex flex-col items-center justify-center cursor-row-resize z-10 group transition-all shrink-0"
              onMouseDown={(e) => {
                setIsResizingCenter(true);
                setDragStart({ x: e.clientX, y: e.clientY });
                setStartDims({ left: leftWidth, right: rightWidth, input: inputHeight });
              }}
            >
              <div className="h-1 w-12 bg-gray-600/20 rounded-full group-hover:bg-[#38bdf8] transition-colors" />
            </div>

            {/* Output */}
            <div className="flex-1 flex flex-col bg-gray-800/40 backdrop-blur-xl border border-gray-700/50 rounded-3xl overflow-hidden shadow-2xl">
              <div className="h-16 bg-gray-900/50 border-b border-gray-700/50 flex items-center px-10 text-[11px] font-black text-gray-300 uppercase tracking-[0.2em] justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 bg-blue-500 rounded-full mr-3 animate-pulse"></span>
                  {inspectedStep ? 'Step Inspection' : 'Redacted Output'}
                  {input && exportBlockedBy && (
                    <span role="status" className="ml-2 normal-case tracking-normal font-semibold text-amber-400">
                      Not ready to export: {exportBlockedBy.charAt(0).toLowerCase() + exportBlockedBy.slice(1)}
                    </span>
                  )}
                </div>
                {inspectedStep && (
                  <button
                    onClick={() => setSelectedStepId(null)}
                    className="text-[10px] bg-[#1f2937] hover:bg-[#374151] px-2 py-1 rounded text-[#9ca3af] transition-colors"
                  >
                    Close Inspection
                  </button>
                )}
              </div>
              <div className="flex-1 bg-transparent p-0 overflow-hidden flex flex-col">
                {engineError && (
                  <div role="alert" className="mx-6 mt-4 px-4 py-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-sm">
                    The redaction engine failed on this input, so there is no output. Change the input or a step to try again. Details: {engineError}
                  </div>
                )}
                {inspectedStep && !inspectedStep.enabled ? (
                  <p className="flex-1 flex items-center justify-center text-sm text-[#9ca3af]">
                    This step is turned off, so it changes nothing.
                  </p>
                ) : inspectedStep ? (
                  <DiffView original={diffOriginal} modified={diffModified} knownTokenIds={canonicalMapById} />
                ) : (
                  <div data-testid="output" className="flex-1 px-6 pb-6 pt-12 font-mono text-sm overflow-auto whitespace-pre-wrap break-words text-[#e5e7eb] relative z-0">
                    {!input ? (
                      <div className="h-full flex items-center justify-center text-gray-600">
                        <div className="text-center">
                          <div className="text-4xl mb-4">🔒</div>
                          <p className="text-sm">Redacted output will appear here</p>
                        </div>
                      </div>
                    ) : (
                      splitTokens(output, (id) => canonicalMapById.has(id), exemptSpans).map((segment, i) => {
                        if (segment.kind === 'exempt') {
                          return (
                            <span
                              key={i}
                              className="text-[#10b981] bg-[#10b981]/10 border-b border-dashed border-[#10b981]/50 rounded-sm px-0.5 cursor-help"
                              title={`Kept deliberately by the ${segment.rule} step's allow rule`}
                            >
                              {segment.value}
                            </span>
                          );
                        }
                        if (segment.kind === 'token') {
                          const entry = canonicalMapById.get(segment.tokenId);
                          return (
                            <Token
                              key={i}
                              id={segment.id}
                              type={entry?.type}
                              count={entry?.occurrences}
                              original={entry?.original}
                              contextBefore={entry?.context_before}
                              contextAfter={entry?.context_after}
                              method={entry?.method}
                              isHighlighted={highlightedToken === segment.id}
                              onHighlight={setHighlightedToken}
                            />
                          );
                        }
                        return <span key={i} className="text-gray-300">{segment.value}</span>;
                      })
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Right Resize Handle */}
          <div
            className="w-4 hover:w-4 flex items-center justify-center cursor-col-resize z-10 group transition-all"
            onMouseDown={(e) => {
              setIsResizingRight(true);
              setDragStart({ x: e.clientX, y: e.clientY });
              setStartDims({ left: leftWidth, right: rightWidth, input: inputHeight });
            }}
          >
            <div className="w-1 h-8 bg-gray-600/20 rounded-full group-hover:bg-[#38bdf8] transition-colors" />
          </div>

          {/* Right Sidebar - Pipeline */}
          <div
            style={{ width: rightWidth }}
            className="shrink-0 bg-[#111827] backdrop-blur-xl border border-[#1f2937] rounded-3xl flex flex-col shadow-2xl overflow-hidden"
          >
            <div className="p-6 border-b border-[#1f2937] flex items-center justify-between">
              <div>
                <h2 className="text-[11px] font-black text-[#e5e7eb] uppercase tracking-[0.2em]">Active Pipeline</h2>
                <p className="text-[10px] text-[#9ca3af] mt-1 uppercase font-bold tracking-widest opacity-60">Reorder • {steps.length} Stages</p>
              </div>
              <div className="flex items-center gap-2 relative">
                <button
                  onClick={() => setShowTemplates(!showTemplates)}
                  className={`p-1.5 rounded-lg transition-all ${showTemplates ? 'text-[#38bdf8] bg-[#38bdf8]/10' : 'text-[#9ca3af] hover:text-[#38bdf8] hover:bg-[#38bdf8]/10'}`}
                  title="Load Template"
                >
                  <LayoutTemplate size={16} />
                </button>

                {showTemplates && (
                  <div className="absolute top-full right-0 mt-2 w-64 bg-[#1e293b] border border-[#334155] rounded-xl shadow-2xl p-2 z-50">
                    <div className="text-[10px] font-bold text-[#9ca3af] uppercase tracking-wider px-2 py-1 mb-1">Templates</div>
                    <div className="space-y-1">
                      {EXAMPLE_RECIPES.map((recipe, i) => (
                        <button
                          key={i}
                          onClick={() => handleLoadExample(recipe.steps as Step[])}
                          className="w-full text-left px-3 py-2 rounded-lg hover:bg-[#334155] text-sm text-[#e5e7eb] group"
                        >
                          <div className="font-medium group-hover:text-[#38bdf8] transition-colors">{recipe.name}</div>
                          <div className="text-[10px] text-[#9ca3af] line-clamp-1">{recipe.description}</div>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <button
                  onClick={handleSaveRecipe}
                  className="p-1.5 text-[#9ca3af] hover:text-[#38bdf8] hover:bg-[#38bdf8]/10 rounded-lg transition-all"
                  title="Save Recipe"
                >
                  <Download size={16} />
                </button>
                <label className="p-1.5 text-[#9ca3af] hover:text-[#38bdf8] hover:bg-[#38bdf8]/10 rounded-lg transition-all cursor-pointer" title="Load Recipe">
                  <Upload size={16} />
                  <input
                    type="file"
                    accept=".json"
                    aria-label="Load recipe"
                    onChange={handleLoadRecipe}
                    className="hidden"
                  />
                </label>
                <button
                  onClick={() => setSteps([])}
                  className="p-1.5 text-[#9ca3af] hover:text-[#ef4444] hover:bg-[#ef4444]/10 rounded-lg transition-all"
                  title="Clear Pipeline"
                >
                  <Trash2 size={16} />
                </button>
              </div>
            </div>
            {recipeError && (
              <div className="mx-4 mb-2 px-3 py-2 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs flex items-center justify-between">
                <span>{recipeError}</span>
                <button onClick={() => setRecipeError(null)} className="ml-2 hover:text-red-300 transition-colors">
                  <X size={12} />
                </button>
              </div>
            )}
            <div className="flex-1 overflow-y-auto p-4">
              <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
                <SortableContext items={steps.map(s => s.id)} strategy={verticalListSortingStrategy}>
                  <div className="space-y-3">
                    {steps.map((step) => {
                      // engineTypeFor bridges the UI's camelCase step types and the
                      // snake_case types the engine records (e.g. jsonKey → json_key).
                      const matchCount = matchCountsByType.get(engineTypeFor(step.type)) ?? 0;

                      return (
                        <PipelineStep
                          key={step.id}
                          step={step}
                          isSelected={selectedStepId === step.id}
                          onSelect={() => setSelectedStepId(selectedStepId === step.id ? null : step.id)}
                          matchCount={matchCount}
                          issue={issueByStep.get(step.id)}
                          onConfigChange={handleStepConfigChange}
                          onLabelChange={handleLabelChange}
                          onToggle={(id) => setSteps(prev => prev.map(s => s.id === id ? { ...s, enabled: !s.enabled } : s))}
                          onRemove={(id) => {
                            setSteps(prev => prev.filter(s => s.id !== id));
                            if (selectedStepId === id) setSelectedStepId(null);
                          }}
                        />
                      );
                    })}
                  </div>
                </SortableContext>
              </DndContext>
            </div>
          </div>
        </div>
      </div>
      {/* About Modal */}
      {showAboutModal && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 animate-in fade-in duration-300">
          <div className="absolute inset-0 bg-black/60 backdrop-blur-md" onClick={() => setShowAboutModal(false)} />
          <div className="relative w-full max-w-2xl max-h-[90vh] bg-[#0f172a]/95 border border-white/10 rounded-[2.5rem] shadow-2xl flex flex-col animate-in zoom-in-95 duration-200">
            <div className="overflow-y-auto custom-scrollbar p-12">
              <div className="flex items-center justify-between mb-12">
                <div className="flex items-center gap-4">
                  <div className="w-12 h-12 bg-[#38bdf8]/10 rounded-2xl flex items-center justify-center border border-[#38bdf8]/20">
                    <img src={logo} className="w-8 h-8 object-contain" alt="ScrubChef" />
                  </div>
                  <div>
                    <h2 className="text-2xl font-bold text-white tracking-tight">ScrubChef</h2>
                    <p className="text-[#9ca3af] text-xs font-medium">Version {__APP_VERSION__}</p>
                  </div>
                </div>
                <button
                  onClick={() => setShowAboutModal(false)}
                  className="p-2 text-[#9ca3af] hover:text-white hover:bg-white/5 rounded-xl transition-all"
                >
                  <X size={20} />
                </button>
              </div>

              <div className="flex flex-col gap-12">
                <section>
                  <h3 className="text-[#38bdf8] text-[10px] uppercase font-black tracking-[0.3em] mb-4 opacity-70 px-1">Developed By</h3>
                  <div className="bg-white/5 border border-white/10 rounded-[2rem] p-8 transition-all hover:bg-white/[0.08] hover:border-white/20">
                    <div className="flex items-center gap-5">
                      <div className="w-14 h-14 rounded-full bg-gradient-to-br from-[#38bdf8] to-purple-600 flex items-center justify-center font-bold text-lg shadow-xl shadow-[#38bdf8]/20">C</div>
                      <div>
                        <div className="text-base font-bold text-white tracking-wide">c0dewhacker</div>
                        <div className="text-xs text-[#9ca3af] font-medium opacity-60 mt-1">https://github.com/c0dewhacker/ScrubChef</div>
                      </div>
                    </div>
                  </div>
                </section>

                <section>
                  <h3 className="text-[#38bdf8] text-[10px] uppercase font-black tracking-[0.3em] mb-4 opacity-70 px-1">What is ScrubChef?</h3>
                  <div className="text-[15px] text-[#9ca3af] leading-relaxed bg-white/5 border border-white/10 rounded-[2rem] p-8 font-medium">
                    ScrubChef is a high-performance, local-first redaction engine. Using a Rust-compiled WASM core, it processes logs and documents entirely in your browser. No data ever leaves your session, providing a truly air-gapped experience for handling sensitive PII and secrets.
                  </div>
                </section>

                <section className="bg-amber-500/10 border border-amber-500/20 rounded-2xl p-5">
                  <div className="flex gap-3">
                    <Shield className="text-amber-400 shrink-0" size={18} />
                    <div>
                      <h4 className="text-amber-400 text-xs font-bold uppercase tracking-wider mb-1">Human-in-the-loop Warning</h4>
                      <p className="text-[#9ca3af] text-xs leading-relaxed">
                        While ScrubChef is powerful, automated redaction is never 100% perfect. <span className="text-white font-bold">Always double-check the redacted output</span> before sharing logs. Use the "Inspection Mode" (Eye icon) to verify specific step behavior.
                      </p>
                    </div>
                  </div>
                </section>
              </div>

              <div className="mt-12 pt-10 border-t border-white/5">
                <button
                  onClick={() => setShowAboutModal(false)}
                  className="w-full py-5 bg-[#38bdf8] hover:bg-[#0ea5e9] text-white font-bold rounded-2xl transition-all shadow-2xl shadow-[#38bdf8]/20 active:scale-[0.99] text-base tracking-wide"
                >
                  Get Started
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default App
