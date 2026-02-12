# CMake generated Testfile for 
# Source directory: /home/khanh.dao/Projects/SideProjects/Zatnett
# Build directory: /home/khanh.dao/Projects/SideProjects/Zatnett/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[result_test]=] "/home/khanh.dao/Projects/SideProjects/Zatnett/build/result_test")
set_tests_properties([=[result_test]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;147;add_test;/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;0;")
add_test([=[error_test]=] "/home/khanh.dao/Projects/SideProjects/Zatnett/build/error_test")
set_tests_properties([=[error_test]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;147;add_test;/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;0;")
add_test([=[secure_string_test]=] "/home/khanh.dao/Projects/SideProjects/Zatnett/build/secure_string_test")
set_tests_properties([=[secure_string_test]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;147;add_test;/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;0;")
add_test([=[crypto_test]=] "/home/khanh.dao/Projects/SideProjects/Zatnett/build/crypto_test")
set_tests_properties([=[crypto_test]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;147;add_test;/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;0;")
add_test([=[identity_test]=] "/home/khanh.dao/Projects/SideProjects/Zatnett/build/identity_test")
set_tests_properties([=[identity_test]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;147;add_test;/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;0;")
add_test([=[policy_test]=] "/home/khanh.dao/Projects/SideProjects/Zatnett/build/policy_test")
set_tests_properties([=[policy_test]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;147;add_test;/home/khanh.dao/Projects/SideProjects/Zatnett/CMakeLists.txt;0;")
subdirs("_deps/spdlog-build")
subdirs("_deps/yaml_cpp-build")
subdirs("_deps/nlohmann_json-build")
subdirs("_deps/googletest-build")
