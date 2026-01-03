import json
import logging
import os
from collections import defaultdict, Counter

from lib.cuckoo.common.abstracts import Processing
from lib.cuckoo.common.exceptions import CuckooProcessingError

log = logging.getLogger(__name__)

__author__ = "CAPEv2-FLIRT-Integration"
__version__ = "1.0.0"


class FLIRT(Processing):
    """Processing module for FLIRT function signature analysis from IDB files."""

    def run(self):
        """Main processing method for FLIRT analysis results."""
        self.key = "flirt"

        # Check for uploaded JSON file first (main method after upload fix)
        flirt_json_path = os.path.join(self.analysis_path, "logs", "flirt_analysis.json")
        # Check for streaming log data as backup
        flirt_log_path = os.path.join(self.analysis_path, "logs", "flirt_analysis.log")

        if os.path.exists(flirt_json_path):
            # Process uploaded JSON file (preferred after upload fix)
            return self._process_json_file(flirt_json_path)
        elif os.path.exists(flirt_log_path):
            # Process streaming log data as fallback
            return self._process_streaming_log(flirt_log_path)
        else:
            log.debug("No FLIRT analysis results found at %s or %s", flirt_json_path, flirt_log_path)
            return {}

    def _process_streaming_log(self, log_path):
        """Process FLIRT data from streaming log file."""
        try:
            call_log = []
            function_stats = defaultdict(int)
            flirt_functions = {}
            summary_data = {}

            with open(log_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    try:
                        # Try to parse as JSON
                        if line.startswith('{'):
                            data = json.loads(line)

                            # Check if this is a summary line
                            if 'flirt_summary' in data:
                                summary_data = data['flirt_summary']
                                if 'flirt_functions' in summary_data:
                                    flirt_functions.update(summary_data['flirt_functions'])
                                continue

                            # Check if this is a function call event
                            if 'function' in data and 'timestamp' in data:
                                call_log.append(data)
                                func_name = data.get('function', 'unknown')
                                function_stats[func_name] += 1

                        # Handle raw bpftrace output lines
                        elif '[FLIRT]' in line or '[USER]' in line:
                            # Parse bpftrace output format
                            call_info = self._parse_bpftrace_line(line)
                            if call_info:
                                call_log.append(call_info)
                                func_name = call_info.get('function', 'unknown')
                                function_stats[func_name] += 1

                    except json.JSONDecodeError:
                        # Skip non-JSON lines
                        continue
                    except Exception as e:
                        log.debug(f"Error processing FLIRT log line: {e}")
                        continue

            # Build final results
            if summary_data.get('flirt_functions'):
                functions_data = summary_data['flirt_functions']
            else:
                # Build function data from collected stats
                functions_data = {}
                for func_name, count in function_stats.items():
                    functions_data[func_name] = {
                        'call_count': count,
                        'is_flirt': any('[FLIRT]' in str(call.get('function', ''))
                                      for call in call_log if call.get('function') == func_name)
                    }

            # Create comprehensive results
            processed_data = {
                'flirt_functions': functions_data,
                'function_calls': dict(function_stats),
                'call_log': call_log,
                'summary': summary_data.get('summary', {
                    'total_functions': len(functions_data),
                    'total_calls': sum(function_stats.values()),
                    'unique_functions_called': len(function_stats)
                })
            }

            results = {
                "enabled": True,
                "functions": processed_data.get("flirt_functions", {}),
                "call_statistics": processed_data.get("function_calls", {}),
                "call_log": processed_data.get("call_log", []),
                "summary": processed_data.get("summary", {}),
                "analysis": self._analyze_flirt_results(processed_data)
            }

            return results

        except Exception as e:
            log.error(f"Failed to process FLIRT streaming log: {e}")
            return {}

    def _process_json_file(self, json_path):
        """Process FLIRT data from uploaded JSON file (main method)."""
        try:
            log.info("Processing FLIRT JSON file: %s", json_path)
            with open(json_path, 'r') as f:
                data = json.load(f)

            log.info("FLIRT JSON data keys: %s", list(data.keys()))

            # Process the FLIRT results
            results = {
                "enabled": True,
                "functions": data.get("flirt_functions", {}),
                "call_statistics": data.get("function_calls", {}),
                "call_log": data.get("call_log", []),
                "summary": data.get("summary", {}),
                "analysis": self._analyze_flirt_results(data)
            }

            log.info("FLIRT processing completed. Found %d functions, %d calls",
                    len(results["functions"]),
                    len(results["call_log"]))

            return results

        except Exception as e:
            log.error("Failed to process FLIRT JSON file %s: %s", json_path, e)
            raise CuckooProcessingError(f"Failed to process FLIRT JSON file: {e}")

    def _parse_bpftrace_line(self, line):
        """Parse a raw bpftrace output line into structured data."""
        try:
            import re
            import time

            # Parse function call lines: "[FLIRT] Function func_name called at address by PID pid"
            match = re.search(r'(\[FLIRT\]|\[USER\])\s+Function\s+(\S+)\s+called\s+at\s+(\w+)\s+by\s+PID\s+(\d+)', line)
            if match:
                tag = match.group(1)
                func_name = match.group(2)
                address = match.group(3)
                pid = int(match.group(4))

                return {
                    'timestamp': time.time(),
                    'function': func_name,
                    'address': address,
                    'pid': pid,
                    'is_flirt': tag == '[FLIRT]'
                }

            return None

        except Exception as e:
            log.debug(f"Error parsing bpftrace line: {e}")
            return None

    def _analyze_flirt_results(self, data):
        """Analyze FLIRT results to provide meaningful insights."""
        try:
            functions = data.get("flirt_functions", {})
            call_counts = data.get("function_calls", {})
            call_log = data.get("call_log", [])

            analysis = {
                "signature_coverage": self._calculate_signature_coverage(functions),
                "most_active_functions": self._get_most_active_functions(call_counts),
                "flirt_vs_unknown": self._analyze_flirt_vs_unknown(functions, call_counts),
                "function_call_timeline": self._analyze_call_timeline(call_log),
                "execution_patterns": self._analyze_execution_patterns(call_log)
            }

            return analysis

        except Exception as e:
            log.error(f"Error analyzing FLIRT results: {e}")
            return {}

    def _calculate_signature_coverage(self, functions):
        """Calculate what percentage of functions have FLIRT signatures."""
        try:
            if not functions:
                return {"coverage_percentage": 0, "flirt_count": 0, "total_count": 0}

            flirt_functions = sum(1 for f in functions.values() if f.get('is_flirt', False))
            total_functions = len(functions)

            coverage = (flirt_functions / total_functions) * 100 if total_functions > 0 else 0

            return {
                "coverage_percentage": round(coverage, 2),
                "flirt_count": flirt_functions,
                "total_count": total_functions,
                "unknown_count": total_functions - flirt_functions
            }

        except Exception as e:
            log.error(f"Error calculating signature coverage: {e}")
            return {}

    def _get_most_active_functions(self, call_counts, top_n=10):
        """Get the most frequently called functions."""
        try:
            if not call_counts:
                return []

            # Sort by call count
            sorted_functions = sorted(call_counts.items(), key=lambda x: x[1], reverse=True)

            return [
                {"function": func, "call_count": count}
                for func, count in sorted_functions[:top_n]
            ]

        except Exception as e:
            log.error(f"Error getting most active functions: {e}")
            return []

    def _analyze_flirt_vs_unknown(self, functions, call_counts):
        """Compare activity between FLIRT-identified and unknown functions."""
        try:
            flirt_calls = 0
            unknown_calls = 0
            flirt_funcs = []
            unknown_funcs = []

            for func_name, func_info in functions.items():
                call_count = call_counts.get(func_name, 0)

                if func_info.get('is_flirt', False):
                    flirt_calls += call_count
                    if call_count > 0:
                        flirt_funcs.append({"name": func_name, "calls": call_count})
                else:
                    unknown_calls += call_count
                    if call_count > 0:
                        unknown_funcs.append({"name": func_name, "calls": call_count})

            # Sort by call count
            flirt_funcs.sort(key=lambda x: x['calls'], reverse=True)
            unknown_funcs.sort(key=lambda x: x['calls'], reverse=True)

            total_calls = flirt_calls + unknown_calls

            return {
                "flirt_signature_calls": flirt_calls,
                "unknown_function_calls": unknown_calls,
                "total_calls": total_calls,
                "flirt_percentage": round((flirt_calls / total_calls) * 100, 2) if total_calls > 0 else 0,
                "top_flirt_functions": flirt_funcs[:5],
                "top_unknown_functions": unknown_funcs[:5]
            }

        except Exception as e:
            log.error(f"Error analyzing FLIRT vs unknown functions: {e}")
            return {}

    def _analyze_call_timeline(self, call_log):
        """Analyze the timeline of function calls."""
        try:
            if not call_log:
                return {}

            # Group calls by function and timestamp
            flirt_calls_over_time = []
            unknown_calls_over_time = []

            for call in call_log:
                if call.get('is_flirt', False):
                    flirt_calls_over_time.append({
                        "timestamp": call.get('timestamp', 0),
                        "function": call.get('function', 'unknown'),
                        "pid": call.get('pid', 0)
                    })
                else:
                    unknown_calls_over_time.append({
                        "timestamp": call.get('timestamp', 0),
                        "function": call.get('function', 'unknown'),
                        "pid": call.get('pid', 0)
                    })

            return {
                "total_logged_calls": len(call_log),
                "flirt_calls_timeline": flirt_calls_over_time,
                "unknown_calls_timeline": unknown_calls_over_time,
                "first_call_timestamp": min((c.get('timestamp', 0) for c in call_log), default=0),
                "last_call_timestamp": max((c.get('timestamp', 0) for c in call_log), default=0)
            }

        except Exception as e:
            log.error(f"Error analyzing call timeline: {e}")
            return {}

    def _analyze_execution_patterns(self, call_log):
        """Analyze execution patterns from the call log."""
        try:
            if not call_log:
                return {}

            # Analyze PIDs and function sequences
            pid_activity = defaultdict(int)
            function_sequences = []
            unique_pids = set()

            for call in call_log:
                pid = call.get('pid', 0)
                function = call.get('function', 'unknown')
                is_flirt = call.get('is_flirt', False)

                pid_activity[pid] += 1
                unique_pids.add(pid)

                function_sequences.append({
                    "function": function,
                    "pid": pid,
                    "is_flirt": is_flirt,
                    "timestamp": call.get('timestamp', 0)
                })

            # Find most active PID
            most_active_pid = max(pid_activity.keys(), key=lambda x: pid_activity[x]) if pid_activity else 0

            return {
                "unique_processes": len(unique_pids),
                "most_active_pid": most_active_pid,
                "most_active_pid_calls": pid_activity.get(most_active_pid, 0),
                "pid_activity_distribution": dict(pid_activity),
                "execution_sequence_sample": function_sequences[:50]  # First 50 calls
            }

        except Exception as e:
            log.error(f"Error analyzing execution patterns: {e}")
            return {}
