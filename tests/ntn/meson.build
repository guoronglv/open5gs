# Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration

if have_sqlite
    ciot_ntn_test_exe = executable('ciot-ntn-test',
        sources : files('ciot_ntn_test.c'),
        include_directories : srcinc,
        dependencies : [libcore_dep,
                        libcrypt_dep,
                        libdbi_dep,
                        libciot_dep])

    test('ciot-ntn', ciot_ntn_test_exe, is_parallel : false, suite : 'ntn')
endif

access_test = executable('ntn-access-test', files('access_test.c'))
test('ntn-access', access_test, suite : 'ntn')

s11u_test = executable('s11u-test', files('s11u_test.c'),
    dependencies : [libgtp_dep])
test('s11u', s11u_test, suite : 'ntn')
