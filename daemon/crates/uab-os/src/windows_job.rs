//! G134 Windows Parity: Win32 Job Object containment for `os_shell_run`.
//!
//! Assigns every agent shell process on Windows to a dedicated kernel Job Object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Every descendant process — including detached
//! `Start-Process`, `cmd /c start`, or nested child trees — automatically inherits the
//! Job Object and is terminated atomically by the Windows kernel on:
//! - global Kill Switch trip
//! - shell timeout
//! - session stop / pause / delete
//! - normal shell exit (no background detached processes outlive the command)
//! - Core crash / hard termination (kernel closes Job handle -> kills entire tree)

#![cfg(windows)]
#![allow(non_camel_case_types)]

use anyhow::{Result, anyhow};
use std::ffi::c_void;
use std::time::Duration;

type HANDLE = *mut c_void;
type BOOL = i32;
type DWORD = u32;
type ULONG_PTR = usize;

const JOB_OBJECT_BASIC_PROCESS_ID_LIST: u32 = 3;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;
const PROCESS_TERMINATE: DWORD = 0x0001;
const PROCESS_SET_QUOTA: DWORD = 0x0100;

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: DWORD,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: DWORD,
    affinity: ULONG_PTR,
    priority_class: DWORD,
    scheduling_class: DWORD,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct JobObjectBasicProcessIdListBuf {
    number_of_assigned_processes: DWORD,
    number_of_process_ids_in_list: DWORD,
    process_id_list: [ULONG_PTR; 128],
}

unsafe extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: u32,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: DWORD,
    ) -> BOOL;
    fn QueryInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: u32,
        lp_job_object_information: *mut c_void,
        cb_job_object_information_length: DWORD,
        lp_return_length: *mut DWORD,
    ) -> BOOL;
    fn OpenProcess(
        dw_desired_access: DWORD,
        b_inherit_handle: BOOL,
        dw_process_id: DWORD,
    ) -> HANDLE;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
    fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> BOOL;
    fn CloseHandle(h_object: HANDLE) -> BOOL;
    fn GetLastError() -> DWORD;
}

pub struct WindowsJobObject {
    handle: HANDLE,
}

// SAFETY: Win32 Job Object HANDLEs are thread-safe kernel handles synchronized by the OS.
unsafe impl Send for WindowsJobObject {}
unsafe impl Sync for WindowsJobObject {}

impl WindowsJobObject {
    pub fn new_kill_on_close() -> Result<Self> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(anyhow!("CreateJobObjectW failed (Win32 error {})", err));
        }

        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as DWORD,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                CloseHandle(handle);
            }
            return Err(anyhow!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (Win32 error {})",
                err
            ));
        }

        Ok(Self { handle })
    }

    pub fn assign_pid(&self, pid: u32) -> Result<()> {
        let proc_handle =
            unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid as DWORD) };
        if proc_handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(anyhow!("OpenProcess({}) failed (Win32 error {})", pid, err));
        }
        let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        unsafe {
            CloseHandle(proc_handle);
        }
        if ok == 0 {
            return Err(anyhow!(
                "AssignProcessToJobObject({}) failed (Win32 error {})",
                pid,
                err
            ));
        }
        Ok(())
    }

    pub fn list_active_pids(&self) -> Vec<u32> {
        let mut buf = JobObjectBasicProcessIdListBuf {
            number_of_assigned_processes: 0,
            number_of_process_ids_in_list: 0,
            process_id_list: [0; 128],
        };
        let mut ret_len: DWORD = 0;
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                (&mut buf as *mut JobObjectBasicProcessIdListBuf).cast::<c_void>(),
                std::mem::size_of::<JobObjectBasicProcessIdListBuf>() as DWORD,
                &mut ret_len,
            )
        };
        if ok == 0 {
            return Vec::new();
        }
        let count = (buf.number_of_process_ids_in_list as usize).min(buf.process_id_list.len());
        buf.process_id_list[..count]
            .iter()
            .map(|&p| p as u32)
            .collect()
    }

    /// Terminates every process in the Job Object and verifies two consecutive empty PID sweeps.
    pub fn terminate_and_verify(&self) -> (bool, Vec<u32>) {
        unsafe {
            TerminateJobObject(self.handle, 1);
        }
        let mut clean_sweeps = 0u8;
        for _ in 0..40 {
            let pids = self.list_active_pids();
            if pids.is_empty() {
                clean_sweeps += 1;
                if clean_sweeps >= 2 {
                    return (true, Vec::new());
                }
            } else {
                clean_sweeps = 0;
                unsafe {
                    TerminateJobObject(self.handle, 1);
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let remaining = self.list_active_pids();
        (remaining.is_empty(), remaining)
    }
}

impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                TerminateJobObject(self.handle, 1);
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}
