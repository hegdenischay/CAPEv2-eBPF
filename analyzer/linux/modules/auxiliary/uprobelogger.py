from lib.common.abstracts import Auxiliary
from lib.common.results import NetlogFile
from threading import Thread, Event
import subprocess
import re
import idb
import os
import logging

# Set up logging
log = logging.getLogger(__name__)
log.setLevel(logging.INFO)
log.propagate = False  # Prevent double logging in CAPE's main log

class UProbeLogger(Thread, Auxiliary):
    def __init__(self, options={}, config=None):
        Thread.__init__(self)
        Auxiliary.__init__(self, options, config)
        
        self.options = options
        self.config = config
        self.functions = {}
        self.ebpf_script = ""
        try:
            self.enabled = self.config.uprobelogger
        except Exception as e:
            self.enabled = True
            log.warning("Uprobelogger is not defined yet. Assuming enabled.")
        self.stop_event = Event()
        
        log.info(f"Uprobes logger initialized, enabled: {self.enabled}")
        
    def _get_ida_functions(self, idb_path):
        """Extract function addresses from IDB file"""
        try:
            with idb.from_file(idb_path) as db:
                api = idb.IDAPython(db)
                return {api.idc.GetFunctionName(ea): ea for ea in api.idautils.Functions()}
        except Exception as e:
            print(f"Error processing IDB file: {e}")
            return {}
            
    def _generate_ebpf_probe(self):
        """Generate eBPF program with uprobes"""
        ebpf_template = """
#include <uapi/linux/ptrace.h>

%(probes)s

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    return 0;
}
"""
        probes = []
        for func_name, address in self.functions.items():
            probes.append(f"""
int {func_name}_handler(struct pt_regs *ctx) {{
    bpf_trace_printk("Function {func_name} called at 0x%lx\\n", {address});
    return 0;
}}
""")
            
        self.ebpf_script = ebpf_template % {"probes": "\n".join(probes)}
        
    def run(self):
        try:
            # Get target binary path from analysis options
            target_bin = self.options.get("target")
            
            # Check for existing IDB file first
            idb_path = f"{target_bin}.i64"
            if os.path.exists(idb_path):
                self.functions = self._get_ida_functions(idb_path)
                log.info(f"Loaded {len(self.functions)} functions from IDB")
            else:
                log.info("IDB not found, using dynamic uprobe discovery")
                # Fallback to bpftrace/nm method
                try:
                    bpftrace_result = subprocess.run(
                        ["bpftrace", "-l", f"uprobe:{target_bin}*"],
                        capture_output=True, text=True, check=True
                    )
                    log.info(f"bpftrace stdout: {bpftrace_result.stdout}")
                    log.info(f"bpftrace stderr: {bpftrace_result.stderr}")
                    
                    self.functions = {}
                    for probe in bpftrace_result.stdout.splitlines():
                        if match := re.match(r"uprobe:.+?:(.+)$", probe):
                            func = match.group(1)
                            try:
                                nm_result = subprocess.run(
                                    ["nm", "-D", target_bin, func],
                                    capture_output=True, text=True, check=True
                                )
                                nm_output = nm_result.stdout
                                log.info(f"nm stdout: {nm_result.stdout}")
                                log.info(f"nm stderr: {nm_result.stderr}")
                                address = int(nm_output.split()[0], 16)
                                self.functions[func] = address
                            except Exception as e:
                                log.info(f"Skipping {func}: {str(e).splitlines()[0]}")
                                
                except subprocess.CalledProcessError as e:
                    log.info(f"Dynamic discovery failed: {e.stderr.strip()}")
                    return

            if not self.functions:
                log.info("No instrumentation targets available")
                return
                
            # Generate eBPF program
            self._generate_ebpf_probe()
            
            # Save generated eBPF code
            with open("uprobes.c", "w") as f:
                f.write(self.ebpf_script)
                
            # Compile and load eBPF program
            try:
                clang_result = subprocess.run(
                    ["clang", "-O2", "-target", "bpf", "-c", "uprobes.c", "-o", "uprobes.o"],
                    capture_output=True, text=True, check=True
                )
                log.info(f"clang stdout: {clang_result.stdout}")
                log.info(f"clang stderr: {clang_result.stderr}")
                
                load_result = subprocess.run(
                    ["sudo", "bpftool", "prog", "load", "uprobes.o", "/sys/fs/bpf/uprobes"],
                    capture_output=True, text=True, check=True
                )
                log.info(f"bpftool load stdout: {load_result.stdout}")
                log.info(f"bpftool load stderr: {load_result.stderr}")
                
                # Attach uprobes
                for func_name, address in self.functions.items():
                    attach_cmd = (
                        f"sudo bpftool prog attach id $(bpftool prog show | grep uprobes | awk '{{print $1}}') "
                        f"uprobe path {target_bin} offset {hex(address)} func {func_name}"
                    )
                    attach_result = subprocess.run(
                        attach_cmd, 
                        shell=True,
                        capture_output=True,
                        text=True,
                        check=True
                    )
                    log.info(f"bpftool attach stdout: {attach_result.stdout}")
                    log.info(f"bpftool attach stderr: {attach_result.stderr}")
                    
            except Exception as e:
                log.info(f"eBPF setup failed: {e}")
                return

            # Main monitoring loop
            while not self.stop_event.is_set():
                self.stop_event.wait(1)
                
        except Exception as e:
            log.error(f"Uprobe monitoring failed: {str(e)}")
        finally:
            self._cleanup()
            
    def _cleanup(self):
        # Clean up eBPF programs
        unload_result = subprocess.run(
            ["sudo", "bpftool", "prog", "unload", "/sys/fs/bpf/uprobes"],
            capture_output=True,
            text=True
        )
        log.info(f"bpftool unload stdout: {unload_result.stdout}")
        log.info(f"bpftool unload stderr: {unload_result.stderr}")

    def start(self):
        if self.enabled:
            self.thread = Thread(target=self.start)
            self.thread.start()
            return True
        return False

    def stop(self):
        self.stop_event.set()
        if self.is_alive():
            self.join(timeout=5)
        return True