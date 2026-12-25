# Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration

libciot_sources = files('''
    ogs-ciot.h
    cp-rohc.h
    scef-t6a.h
    sms-nas.h
    ue-store.h

    cp-rohc.c
    scef-t6a.c
    sms-nas.c
    ue-store.c
'''.split())

libciot_inc = include_directories('.')

libciot = library('ogsciot',
    sources : libciot_sources,
    version : libogslib_version,
    c_args : '-DOGS_CIOT_COMPILATION',
    include_directories : [libciot_inc, libinc],
    dependencies : [libdbi_dep, libcrypt_dep],
    install : true)

libciot_dep = declare_dependency(
    link_with : libciot,
    include_directories : [libciot_inc, libinc],
    dependencies : [libdbi_dep, libcrypt_dep])
