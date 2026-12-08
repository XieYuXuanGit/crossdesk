-- Import explicit options so Xmake can discover desktop options on a clean runner.
function main(role, destination)
    assert(role == "controller" or role == "agent", "Invalid managed role")
    io.save(destination, {
        plat = "windows", arch = "x64", mode = "release",
        CROSSDESK_BUILD_DESKTOP = true, CROSSDESK_BUILD_CLI = false,
        CROSSDESK_PORTABLE = true, CROSS_MANAGED_ROLE = role, USE_CUDA = false
    })
end
