import logging

from avocado.utils import process

from virttest import remote
from virttest import utils_package
from virttest import virsh

from virttest.libvirt_xml import vm_xml
from virttest.utils_libvirt import libvirt_secret
from virttest.utils_libvirt import libvirt_vmxml
from virttest.utils_test import libvirt

from provider.migration import base_steps

LOG = logging.getLogger('avocado.' + __name__)


def toggle_fips_mode(host_session, enable, test):
    """
    Enable or disable FIPS mode on a host via an existing SSH session.
    The caller must reboot the host afterward for the change to take effect.

    :param host_session: ShellSession to the target host
    :param enable: bool, True to enable FIPS, False to disable
    :param test: test object
    """
    action = "--enable" if enable else "--disable"
    cmd = "fips-mode-setup %s" % action
    status, output = host_session.cmd_status_output(cmd, timeout=120)
    if status:
        test.error("Failed to run '%s': %s" % (cmd, output))
    LOG.info("FIPS mode %s requested (reboot required)", action)


def verify_fips_mode(host_session, expected_enabled, test):
    """
    Verify that FIPS mode matches the expected state on a host.

    :param host_session: ShellSession to the target host
    :param expected_enabled: bool
    :param test: test object
    """
    status, output = host_session.cmd_status_output("fips-mode-setup --check", timeout=30)
    if status:
        test.error("Failed to check FIPS mode: %s" % output)
    fips_on = "is enabled" in output.lower()
    if fips_on != expected_enabled:
        test.error("FIPS mode mismatch: expected %s, got '%s'"
                   % ("enabled" if expected_enabled else "disabled", output.strip()))
    LOG.info("FIPS mode verified: %s", output.strip())


def install_swtpm_packages(host_session, swtpm_pkg, libtpms_pkg, test):
    """
    Install specific swtpm and libtpms packages on a host.

    :param host_session: ShellSession to the target host (None for local)
    :param swtpm_pkg: swtpm package spec (e.g. "swtpm-0.7.3" or "swtpm")
    :param libtpms_pkg: libtpms package spec
    :param test: test object
    """
    for pkg in (libtpms_pkg, swtpm_pkg):
        cmd = "yum install -y %s" % pkg
        if host_session:
            status, output = host_session.cmd_status_output(cmd, timeout=300)
        else:
            result = process.run(cmd, shell=True, ignore_status=True, timeout=300)
            status = result.exit_status
            output = result.stdout_text
        if status:
            test.error("Failed to install %s: %s" % (pkg, output))
    LOG.info("Installed %s and %s", swtpm_pkg, libtpms_pkg)


def check_vtpm_func(params, vm, test, remote_host=False):
    """
    Check vtpm function by running a TPM command inside the guest.

    :param params: dict, test parameters
    :param vm: VM object
    :param test: test object
    :param remote_host: True if VM is currently on the destination host
    """
    tpm_cmd = params.get("tpm_cmd")
    dest_uri = params.get("virsh_migrate_desturi")
    src_uri = params.get("virsh_migrate_connect_uri")
    if remote_host:
        if vm.serial_console is not None:
            vm.cleanup_serial_console()
        vm.connect_uri = dest_uri
    if vm.serial_console is None:
        vm.create_serial_console()
    vm_session = vm.wait_for_serial_login(timeout=240)
    if not utils_package.package_install("tpm2-tools", vm_session):
        test.error("Failed to install tpm2-tools in vm")
    cmd_result = vm_session.cmd_status(tpm_cmd)
    vm_session.close()
    if remote_host:
        if vm.serial_console is not None:
            vm.cleanup_serial_console()
        vm.connect_uri = src_uri
    if cmd_result:
        test.fail("Fail to run '%s': %s" % (tpm_cmd, cmd_result))


def create_nvram_key(vm, test):
    """
    Create a persistent key in the TPM NVRAM inside the guest.

    :param vm: VM object
    :param test: test object
    """
    vm_session = vm.wait_for_serial_login(timeout=240)
    cmds = [
        "tpm2_nvdefine 0x1500001 -s 32 -a 'ownerread|ownerwrite'",
        "echo -n 'fips-migration-test-data-1234567' | tpm2_nvwrite 0x1500001 -i -",
    ]
    for cmd in cmds:
        status, output = vm_session.cmd_status_output(cmd, timeout=60)
        if status:
            vm_session.close()
            test.fail("Failed to create NVRAM key with '%s': %s" % (cmd, output))
    vm_session.close()
    LOG.info("NVRAM key created at index 0x1500001")


def verify_nvram_key(vm, test, remote_host=False, dest_uri=None, src_uri=None):
    """
    Verify the NVRAM key created by create_nvram_key() still exists
    and has the expected data.

    :param vm: VM object
    :param test: test object
    :param remote_host: True if VM is on the destination host
    :param dest_uri: destination URI
    :param src_uri: source URI
    """
    if remote_host:
        if vm.serial_console is not None:
            vm.cleanup_serial_console()
        vm.connect_uri = dest_uri
    if vm.serial_console is None:
        vm.create_serial_console()
    vm_session = vm.wait_for_serial_login(timeout=240)
    status, output = vm_session.cmd_status_output(
        "tpm2_nvread 0x1500001 -s 32 | tr -d '\\0'", timeout=60)
    vm_session.close()
    if remote_host:
        if vm.serial_console is not None:
            vm.cleanup_serial_console()
        vm.connect_uri = src_uri
    if status:
        test.fail("Failed to read NVRAM key after migration: %s" % output)
    expected = "fips-migration-test-data-1234567"
    if expected not in output:
        test.fail("NVRAM data mismatch: expected '%s', got '%s'" % (expected, output))
    LOG.info("NVRAM key verified successfully after migration")


def set_secret(params):
    """
    Set vTPM encryption secret on both source and destination hosts.

    :param params: dict, test parameters
    """
    auth_sec_dict = eval(params.get("auth_sec_dict"))
    secret_value = params.get("secret_value")
    remote_pwd = params.get("migrate_dest_pwd")
    remote_ip = params.get("migrate_dest_host")
    remote_user = params.get("remote_user", "root")

    def _create_secret(session=None, remote_args=None):
        libvirt_secret.clean_up_secrets(session)
        sec_uuid = libvirt.create_secret(auth_sec_dict, remote_args=remote_args)
        auth_sec_dict.update({"sec_uuid": sec_uuid})
        if session:
            session.secret_set_value(sec_uuid, secret_value, encode=True,
                                     debug=True, ignore_status=True)
            session.close_session()
        else:
            virsh.secret_set_value(sec_uuid, secret_value, encode=True, debug=True)

    _create_secret()
    params.update({"auth_sec_dict": auth_sec_dict})
    virsh_dargs = {'remote_ip': remote_ip, 'remote_user': remote_user,
                   'remote_pwd': remote_pwd, 'unprivileged_user': None,
                   'ssh_remote_auth': True}
    remote_virsh_session = virsh.VirshPersistent(**virsh_dargs)
    _create_secret(session=remote_virsh_session, remote_args=virsh_dargs)


def setup_vtpm(params, test, vm):
    """
    Setup vTPM device in guest xml.

    :param params: dict, test parameters
    :param test: test object
    :param vm: VM object
    """
    vm_name = params.get("migrate_main_vm")
    tpm_dict = eval(params.get('tpm_dict', '{}'))
    auth_sec_dict = params.get("auth_sec_dict")

    if vm.is_alive():
        vm.destroy(gracefully=False)
    vmxml = vm_xml.VMXML.new_from_inactive_dumpxml(vm_name)
    vmxml.remove_all_device_by_type('tpm')

    tpm_dict['backend']['encryption_secret'] = auth_sec_dict['sec_uuid']
    libvirt_vmxml.modify_vm_device(vmxml, 'tpm', tpm_dict)

    vm.start()
    vm.wait_for_login().close()


def run(test, params, env):
    """
    Test vTPM migration across hosts with different swtpm/libtpms versions
    and FIPS mode combinations.

    The test matrix covers:
      - Source FIPS on/off x Destination FIPS on/off (4 combos)
      - Legacy swtpm/libtpms on source, modern on destination

    Steps:
      1. Verify FIPS mode on both hosts matches the variant config
         (FIPS must be pre-configured; toggling requires a reboot)
      2. Install the specified swtpm/libtpms packages on each host
      3. Set up vTPM secrets and device in the guest
      4. Boot guest, create a key in TPM NVRAM
      5. Migrate guest from source to destination
      6. Verify TPM function and NVRAM key integrity after migration
      7. Optionally migrate back and re-verify

    :param test: test object
    :param params: Dictionary with the test parameters
    :param env: Dictionary with test environment.
    """

    def setup_test():
        test.log.info("Setup: verify FIPS mode on both hosts.")
        fips_src = params.get("fips_mode_src", "disabled") == "enabled"
        fips_dst = params.get("fips_mode_dst", "disabled") == "enabled"

        src_session = remote.wait_for_login(
            "ssh", src_host, "22", "root", src_pwd, r"[\#\$]\s*$")
        verify_fips_mode(src_session, fips_src, test)
        src_session.close()

        dst_session = remote.wait_for_login(
            "ssh", dst_host, "22", remote_user, remote_pwd, r"[\#\$]\s*$")
        verify_fips_mode(dst_session, fips_dst, test)

        test.log.info("Setup: install swtpm/libtpms packages.")
        src_swtpm = params.get("src_swtpm_pkg", "swtpm")
        src_libtpms = params.get("src_libtpms_pkg", "libtpms")
        dst_swtpm = params.get("dst_swtpm_pkg", "swtpm")
        dst_libtpms = params.get("dst_libtpms_pkg", "libtpms")

        install_swtpm_packages(None, src_swtpm, src_libtpms, test)
        install_swtpm_packages(dst_session, dst_swtpm, dst_libtpms, test)
        dst_session.close()

        test.log.info("Setup: configure vTPM secrets and device.")
        set_secret(params)
        migration_obj.setup_connection()
        setup_vtpm(params, test, vm)

    def verify_pre_migration():
        test.log.info("Pre-migration: verify TPM and create NVRAM key.")
        check_vtpm_func(params, vm, test)
        create_nvram_key(vm, test)

    def verify_post_migration():
        test.log.info("Post-migration: verify TPM function and NVRAM key.")
        check_vtpm_func(params, vm, test, remote_host=True)
        verify_nvram_key(vm, test, remote_host=True,
                         dest_uri=params.get("virsh_migrate_desturi"),
                         src_uri=params.get("virsh_migrate_connect_uri"))

    def verify_post_migrate_back():
        migrate_vm_back = "yes" == params.get("migrate_vm_back", "no")
        if not migrate_vm_back:
            return
        test.log.info("Post-migrate-back: verify TPM function and NVRAM key.")
        check_vtpm_func(params, vm, test)
        verify_nvram_key(vm, test)

    def cleanup_test():
        test.log.info("Cleanup steps.")
        swtpm_path = params.get("swtpm_path", "/var/lib/libvirt/swtpm/")

        migration_obj.cleanup_connection()

        cmd = "rm -rf %s/*" % swtpm_path
        remote.run_remote_cmd(cmd, params)
        process.run(cmd, shell=True, ignore_status=True)

    vm_name = params.get("migrate_main_vm")
    dst_host = params.get("migrate_dest_host")
    src_host = params.get("migrate_source_host")
    src_pwd = params.get("migrate_source_pwd")
    remote_pwd = params.get("migrate_dest_pwd")
    remote_user = params.get("remote_user", "root")

    vm = env.get_vm(vm_name)
    migration_obj = base_steps.MigrationBase(test, vm, params)

    try:
        setup_test()
        verify_pre_migration()
        migration_obj.run_migration()
        migration_obj.verify_default()
        verify_post_migration()
        if "yes" == params.get("migrate_vm_back", "no"):
            migration_obj.run_migration_back()
            verify_post_migrate_back()
    finally:
        cleanup_test()
