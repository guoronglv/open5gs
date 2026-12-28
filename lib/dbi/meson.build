# Copyright (C) 2019-2023 by Sukchan Lee <acetcom@gmail.com>
# Copyright (C) 2026 TIENCHU / Open5GS-NTN Integration

libdbi_public_c_args = []
libdbi_deps = [libconfig_dep, libcrypt_dep]

sqlite_opt = get_option('sqlite')
have_sqlite = false
libsqlite_dep = dependency('sqlite3', required : sqlite_opt)
if not libsqlite_dep.found() and not sqlite_opt.disabled()
    libsqlite_dep = cc.find_library('sqlite3', required : sqlite_opt)
endif
if libsqlite_dep.found()
    libdbi_public_c_args += '-DOGS_HAVE_SQLITE'
    libdbi_deps += libsqlite_dep
    have_sqlite = true
endif

mongodb_opt = get_option('mongodb')
libmongoc_dep = disabler()
have_mongodb = false
if not mongodb_opt.disabled()
    libmongoc_dep = dependency('libmongoc-1.0', required : false)
    if not libmongoc_dep.found()
        libmongoc_dep = dependency('mongoc2', required : mongodb_opt.enabled())
    endif
    if libmongoc_dep.found()
        if cc.has_header('mongoc/mongoc.h', dependencies : libmongoc_dep)
            libdbi_public_c_args += ['-DOGS_HAVE_MONGODB', '-DOGS_HAVE_MONGOC_MONGOC_H']
            libdbi_deps += libmongoc_dep
            have_mongodb = true
        elif cc.has_header('mongoc.h', dependencies : libmongoc_dep)
            libdbi_public_c_args += ['-DOGS_HAVE_MONGODB', '-DOGS_HAVE_MONGOC_H']
            libdbi_deps += libmongoc_dep
            have_mongodb = true
        elif mongodb_opt.enabled()
            error('mongoc header not found')
        endif
    endif
endif

if not have_mongodb and not have_sqlite
    error('Neither SQLite3 nor MongoDB backend is available for libogsdbi')
endif

if have_mongodb
    libdbi_sources = files('''
        ogs-dbi.h
        ogs-sqlite.h
        ogs-mongoc.h
        yaml-document-private.h
        policy.h
        policy-file.h
        subscriber-file.h
        eir.h
        equipment-file.h

        ogs-sqlite.c
        ogs-mongoc.c
        yaml-document.c
        policy.c
        policy-file.c
        subscriber-file.c
        subscription.c
        session.c
        ims.c
        eir.c
        equipment-file.c
    '''.split())
else
    libdbi_sources = files('''
        ogs-dbi.h
        ogs-sqlite.h
        ogs-mongoc.h
        policy.h
        policy-file.h
        subscriber-file.h
        eir.h
        equipment-file.h

        ogs-sqlite.c
        ogs-nomongo-stubs.c
        policy.c
    '''.split())
endif

libdbi_c_args = [
    '-DOGS_DBI_COMPILATION',
] + libdbi_public_c_args

libdbi_inc = include_directories('.')

libdbi = library('ogsdbi',
    sources : libdbi_sources,
    version : libogslib_version,
    c_args : libdbi_c_args,
    include_directories : [libdbi_inc, libinc],
    dependencies : libdbi_deps,
    install : true)

libdbi_dep = declare_dependency(
    link_with : libdbi,
    include_directories : [libdbi_inc, libinc],
    compile_args : libdbi_public_c_args,
    dependencies : libdbi_deps)
