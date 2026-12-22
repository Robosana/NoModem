set(repo ${CMAKE_CURRENT_LIST_DIR}/../../..)
set(scan_dir ${repo}/apps/cell_scan/main)

idf_component_register(SRCS "app_main.c"
                            "${scan_dir}/scan.c"
                            "${scan_dir}/pss.c"
                            "${scan_dir}/sss.c"
                            "${scan_dir}/synth.c"
                            "${scan_dir}/sib1.c"
                       INCLUDE_DIRS "." "${scan_dir}"
                       REQUIRES esp_sdr sdr_os lte_phy board_xtal esp_timer lte_passive)

target_include_directories(${COMPONENT_LIB} PRIVATE ${repo}/components/lte_phy)
set_source_files_properties(${scan_dir}/pss.c ${scan_dir}/sss.c ${scan_dir}/synth.c
                            PROPERTIES COMPILE_OPTIONS "-O2;-ffast-math")