from lib.common.abstracts import Auxiliary
from lib.common.results import NetlogFile, upload_to_host
from threading import Thread, Event
import subprocess
import re
import os
import glob
import logging
import json
import time
from collections import defaultdict

try:
    import idb
except ImportError:
    idb = None

# Set up logging
log = logging.getLogger(__name__)
log.setLevel(logging.INFO)
log.propagate = True  # Prevent double logging in CAPE's main log

# Add a file handler for debugging
file_handler = logging.FileHandler('/tmp/flirtlogger_debug.log')
file_handler.setLevel(logging.DEBUG)
formatter = logging.Formatter('%(asctime)s [%(name)s] %(levelname)s: %(message)s')
file_handler.setFormatter(formatter)
log.addHandler(file_handler)

class FLIRTLogger(Auxiliary, Thread):
    """FLIRT-enabled eBPF uprobe logger for function call tracking with FLIRT signature matching."""

    def __init__(self, options={}, config=None):
        log.info("FLIRTLogger.__init__ called with options: %s", options)
        try:
            Auxiliary.__init__(self, options, config)
            log.info("FLIRTLogger auxiliary initialization completed")
        except Exception as e:
            log.error("Error during FLIRTLogger initialization: %s", e, exc_info=True)
            raise

        self.options = options
        self.config = config
        self.functions = {}
        self.function_stats = defaultdict(int)
        self.ebpf_script = ""
        self.bpf_process = None
        self.thread = None
        self.stop_event = Event()
        self.nc = None

        log.info("FLIRTLogger initializing with options: %s", options)
        log.info("FLIRTLogger config object: %s", config)

        try:
            # Check both config and task-specific options
            config_enabled = getattr(self.config, 'flirtlogger', False)
            option_enabled = self.config.get("flirtlogger")

            log.info(f"FLIRT logger config_enabled: {config_enabled}")
            log.info(f"FLIRT logger option_enabled from options: {option_enabled}")
            log.info(f"FLIRT logger option_enabled type: {type(option_enabled)}")

            if option_enabled is not None:
                # Task-specific option takes precedence
                self.enabled = option_enabled in ("1", "yes", "true", True, 1)
                log.info(f"FLIRT logger using task option, enabled: {self.enabled}")
            else:
                # Fall back to config setting
                self.enabled = config_enabled
                log.info(f"FLIRT logger using config setting, enabled: {self.enabled}")
        except Exception as e:
            self.enabled = False
            log.warning("FLIRTLogger configuration error: %s. Disabled by default.", e)

        self.idb_path = self.config.get("idb_path", None)

        log.info("FLIRT logger initialization completed")
        log.info("FLIRT logger enabled: %s", self.enabled)
        log.info("FLIRT logger options: %s", self.options)
        log.info("FLIRT logger IDB path: %s", self.idb_path)
        log.info("FLIRT logger config attributes: %s", [attr for attr in dir(self.config) if not attr.startswith('_')])
        log.info("FLIRT logger starting run...")
        self.thread = Thread(target=self.run)
        self.thread.start()

    def _get_flirt_functions(self, idb_path):
        """Extract function addresses and names from IDB file using FLIRT signatures."""
        functions = {}
        if not idb:
            log.error("IDB library not available. Install 'idb' library for FLIRT analysis.")
            return functions
        try:
            with idb.from_file(idb_path) as db:
                api = idb.IDAPython(db)
                log.info("Extracting FLIRT functions from IDB...")

                for ea in api.idautils.Functions():
                    function_name = api.idc.GetFunctionName(ea)
                    function_flags = api.idc.GetFunctionFlags(ea)
                    log.info(f"Processing function at 0x{ea:x} with name {function_name}")
                    # Check if function has FLIRT signature
                    if function_name and not function_name.startswith("sub_"):
                        functions[function_name] = {
                            'address': ea,
                            'flags': function_flags,
                            'is_flirt': True
                        }
                        log.debug(f"FLIRT function found: {function_name} at 0x{ea:x}")
                    elif function_name:
                        functions[function_name] = {
                            'address': ea,
                            'flags': function_flags,
                            'is_flirt': False
                        }

                log.info(f"Extracted {len(functions)} functions from IDB file")
                return functions

        except Exception as e:
            log.error(f"Error processing IDB file: {e}")
            return {}

    def _generate_bpftrace_script(self):
        """Generate bpftrace script for monitoring FLIRT functions."""
        target_bin = self.config.get("target")
        if not target_bin or not self.functions:
            return ""

        script_lines = ["#!/usr/bin/env bpftrace", ""]

        # Add uprobe for each function
        for func_name, func_info in self.functions.items():
            address = func_info['address']
            is_flirt = func_info['is_flirt']
            flirt_tag = "[FLIRT]" if is_flirt else "[USER]"

            script_lines.append(f"uprobe:{target_bin}:0x{address:x}")
            script_lines.append("{")
            script_lines.append(f'    printf("{flirt_tag} Function {func_name} called at %lx by PID %d\\n", arg0, pid);')
            script_lines.append(f'    @function_calls["{func_name}"] = @function_calls["{func_name}"] + 1;')
            script_lines.append("}")
            script_lines.append("")

        # Add interval to print statistics
        script_lines.extend([
            "interval:s:10",
            "{",
            "    print(@function_calls);",
            "}",
            "",
            "END",
            "{",
            "    print(@function_calls);",
            "    clear(@function_calls);",
            "}"
        ])

        return "\n".join(script_lines)

    def _parse_bpftrace_output(self, line):
        """Parse bpftrace output to extract function call information."""
        try:
            # Parse function call lines
            if "[FLIRT]" in line or "[USER]" in line:
                # Extract function name and update statistics
                match = re.search(r'Function (\S+) called at (\w+) by PID (\d+)', line)
                if match:
                    func_name = match.group(1)
                    address = match.group(2)
                    pid = int(match.group(3))

                    self.function_stats[func_name] += 1
                    is_flirt = "[FLIRT]" in line

                    call_info = {
                        'timestamp': time.time(),
                        'function': func_name,
                        'address': address,
                        'pid': pid,
                        'is_flirt': is_flirt
                    }

                    return call_info

        except Exception as e:
            log.debug(f"Error parsing bpftrace output: {e}")

        return None

    def run(self):
        """Main execution loop for FLIRT logging."""
        log.info("FLIRTLogger.run() method started")
        try:
            # Initialize NetlogFile for streaming results back to host
            self.nc = NetlogFile()
            self.nc.init("logs/flirt_analysis.log", False)
            log.info("FLIRT NetlogFile initialized: %s", self.nc)

            # Check if IDB file is provided
            log.info("FLIRT Logger run() - enabled: %s", self.enabled)
            log.info("Initial idb_path from options: %s", self.idb_path)

            if not self.enabled:
                log.warning("FLIRT Logger is disabled in run(), exiting")
                return

            if not self.idb_path:
                target_bin = self.config.get("target")
                temp_dir = os.environ.get("TEMP", "/tmp")
                log.info(f"Target binary: {target_bin}")
                log.info(f"Temp directory: {temp_dir}")

                # Look for uploaded FLIRT IDB files in multiple locations
                search_paths = [
                    temp_dir,  # Standard temp directory
                    "/tmp",    # Linux default temp
                    ".",       # Current working directory
                    os.path.dirname(target_bin) if target_bin else None,  # Same directory as target
                ]

                # Remove None values
                search_paths = [path for path in search_paths if path]
                log.info(f"Searching for FLIRT IDB files in paths: {search_paths}")

                flirt_idb_files = []
                for search_path in search_paths:
                    if os.path.exists(search_path):
                        pattern_files = glob.glob(os.path.join(search_path, "flirt_idb.*"))
                        flirt_idb_files.extend(pattern_files)
                        log.debug(f"Found files in {search_path}: {pattern_files}")

                log.info(f"Found FLIRT IDB files: {flirt_idb_files}")

                if flirt_idb_files:
                    self.idb_path = flirt_idb_files[0]
                    log.info(f"Using uploaded FLIRT IDB file: {self.idb_path}")
                elif target_bin:
                    # Try common IDB file patterns as fallback
                    potential_paths = [
                        f"{target_bin}.i64",
                        f"{target_bin}.idb",
                        self.config.get("idb_file", "")
                    ]
                    log.info(f"Trying fallback IDB paths: {potential_paths}")

                    for path in potential_paths:
                        if path and os.path.exists(path):
                            self.idb_path = path
                            log.info(f"Found fallback IDB file: {path}")
                            break

            if not self.idb_path or not os.path.exists(self.idb_path):
                temp_dir = os.environ.get('TEMP', '/tmp')
                log.warning("No IDB file found for FLIRT analysis.")
                search_paths = locals().get('search_paths', ['undefined'])
                log.warning(f"Searched locations: {search_paths}")
                log.warning(f"Target binary: {self.config.get('target')}")

                # List files in common locations for debugging
                for debug_path in [temp_dir, "/tmp", "."]:
                    if os.path.exists(debug_path):
                        try:
                            files = os.listdir(debug_path)
                            log.warning(f"Files in {debug_path}: {files}")
                        except Exception as e:
                            log.warning(f"Could not list files in {debug_path}: {e}")
                return

            # Extract functions from IDB
            self.functions = self._get_flirt_functions(self.idb_path)

            if not self.functions:
                log.warning("No functions found in IDB file")
                return

            log.info(f"Monitoring {len(self.functions)} functions with FLIRT support")

            # Generate bpftrace script
            bpftrace_script = self._generate_bpftrace_script()

            if not bpftrace_script:
                log.error("Failed to generate bpftrace script")
                return

            # Save bpftrace script
            script_path = "flirt_trace.bt"
            with open(script_path, "w") as f:
                f.write(bpftrace_script)

            log.info(f"Generated bpftrace script: {script_path}")

            # Start bpftrace process
            try:
                self.bpf_process = subprocess.Popen(
                    ["sudo", "bpftrace", script_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    universal_newlines=True
                )

                log.info("Started bpftrace monitoring")

                # Process output in real-time and stream to host
                call_log = []
                while not self.stop_event.is_set() and self.bpf_process.poll() is None:
                    try:
                        if self.bpf_process.stdout:
                            line = self.bpf_process.stdout.readline()
                        else:
                            line = None
                        if line:
                            # Stream raw line to host for processing
                            if self.nc:
                                self.nc.send(line.encode())

                            call_info = self._parse_bpftrace_output(line.strip())
                            if call_info:
                                call_log.append(call_info)
                                # Also stream parsed JSON data
                                if self.nc:
                                    json_line = json.dumps(call_info) + "\n"
                                    self.nc.send(json_line.encode())

                        # Check for stop event with timeout
                        if self.stop_event.wait(0.1):
                            break

                    except Exception as e:
                        log.debug(f"Error reading bpftrace output: {e}")

                # Save final results summary
                self._save_results(call_log)

            except Exception as e:
                log.error(f"Failed to start bpftrace: {e}")

        except Exception as e:
            log.error("FLIRT monitoring failed: %s", e, exc_info=True)
        finally:
            log.info("FLIRTLogger.run() cleaning up")
            self._cleanup()
            log.info("FLIRTLogger.run() completed")

    def _save_results(self, call_log):
        """Save FLIRT analysis results."""
        try:
            results = {
                'flirt_functions': {},
                'function_calls': dict(self.function_stats),
                'call_log': call_log,
                'summary': {
                    'total_functions': len(self.functions),
                    'flirt_functions': len([f for f in self.functions.values() if f.get('is_flirt', False)]),
                    'total_calls': sum(self.function_stats.values()),
                    'unique_functions_called': len(self.function_stats)
                }
            }

            # Add function details
            for name, info in self.functions.items():
                results['flirt_functions'][name] = {
                    'address': hex(info['address']),
                    'is_flirt': info.get('is_flirt', False),
                    'call_count': self.function_stats.get(name, 0)
                }

            # Stream final summary to host
            if self.nc:
                summary_line = json.dumps({'flirt_summary': results}) + "\n"
                self.nc.send(summary_line.encode())

            # Save to JSON file in logs directory for collection and upload
            logs_dir = "logs"
            if not os.path.exists(logs_dir):
                os.makedirs(logs_dir)
            results_path = os.path.join(logs_dir, "flirt_analysis.json")
            with open(results_path, "w") as f:
                json.dump(results, f, indent=2)

            # Note: Files will be uploaded by collect_logs() method during stop()

            log.info(f"FLIRT analysis results saved to {results_path}")
            log.info(f"Summary: {results['summary']['total_calls']} calls to {results['summary']['unique_functions_called']} functions")

        except Exception as e:
            log.error(f"Failed to save FLIRT results: {e}")

    def _cleanup(self):
        """Clean up bpftrace processes and resources."""
        try:
            if self.bpf_process and self.bpf_process.poll() is None:
                log.info("Terminating bpftrace process")
                self.bpf_process.terminate()
                try:
                    self.bpf_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    log.warning("Force killing bpftrace process")
                    self.bpf_process.kill()

            # Close NetlogFile connection
            if self.nc:
                self.nc.close()
                self.nc = None

            # Ensure any remaining log files are uploaded
            self._upload_remaining_files()

        except Exception as e:
            log.error(f"Error during cleanup: {e}")

    def start(self):
        """Start the FLIRT logger."""
        log.info("FLIRTLogger.start() called")
        log.info("Starting FLIRT logger - enabled: %s", self.enabled)
        try:
            if self.enabled:
                log.info("FLIRT logger is enabled, starting thread")
                log.info("FLIRT logger thread started successfully")
            else:
                log.info("FLIRT logger is disabled, not starting")
        except Exception as e:
            log.error("Error starting FLIRT logger thread: %s", e, exc_info=True)
            raise

    def collect_logs(self):
        """Collect and upload FLIRT analysis logs to host."""
        try:
            # Upload JSON results if they exist
            results_path = os.path.join("logs", "flirt_analysis.json")
            if os.path.exists(results_path):
                upload_to_host(results_path, "logs/flirt_analysis.json")
                log.info("FLIRT analysis results uploaded to host: logs/flirt_analysis.json")

            # Upload debug log if it exists
            debug_log_path = '/tmp/flirtlogger_debug.log'
            if os.path.exists(debug_log_path):
                upload_to_host(debug_log_path, "logs/flirtlogger_debug.log")
                log.info("FLIRT debug log uploaded to host: logs/flirtlogger_debug.log")

            # Upload any additional FLIRT files
            self._upload_remaining_files()

        except Exception as e:
            log.error(f"Failed to collect FLIRT logs: {e}")

    def stop(self):
        """Stop the FLIRT logger."""
        log.info("Stopping FLIRT logger")
        self.stop_event.set()

        # Force save results before stopping
        if hasattr(self, 'function_stats') and self.function_stats:
            log.info("Saving FLIRT results before stopping...")
            try:
                # Create a basic results summary from current data
                call_log = []  # We don't have detailed call log in stop, but that's ok
                self._save_results(call_log)
            except Exception as e:
                log.error(f"Error saving FLIRT results during stop: {e}")

        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=10)

        # Collect logs after thread stops
        if self.enabled:
            self.collect_logs()

    def get_pids(self):
        """Return empty list as this module doesn't track PIDs directly."""
        return []

    def _upload_remaining_files(self):
        """Upload any remaining FLIRT-related files to the host."""
        try:
            # Upload any bpftrace scripts created
            if os.path.exists("flirt_trace.bt"):
                upload_to_host("flirt_trace.bt", "logs/flirt_trace.bt")
                log.info("Uploaded bpftrace script to host")

            # Upload any other log files in logs directory with 'flirt' in name
            if os.path.exists("logs"):
                for filename in os.listdir("logs"):
                    if "flirt" in filename.lower() and filename.endswith(('.log', '.json', '.txt')):
                        local_path = os.path.join("logs", filename)
                        host_path = os.path.join("logs", filename)
                        if os.path.isfile(local_path):
                            upload_to_host(local_path, host_path)
                            log.info(f"Uploaded {filename} to host")

        except Exception as e:
            log.error(f"Error uploading remaining FLIRT files: {e}")
