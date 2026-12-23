fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    uab_os::supervisor::run_shell_supervisor_from_args(&args);
}
