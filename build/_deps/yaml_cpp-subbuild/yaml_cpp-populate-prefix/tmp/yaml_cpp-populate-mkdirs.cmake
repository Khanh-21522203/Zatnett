# Distributed under the OSI-approved BSD 3-Clause License.  See accompanying
# file Copyright.txt or https://cmake.org/licensing for details.

cmake_minimum_required(VERSION 3.5)

file(MAKE_DIRECTORY
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-src"
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-build"
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix"
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix/tmp"
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix/src/yaml_cpp-populate-stamp"
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix/src"
  "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix/src/yaml_cpp-populate-stamp"
)

set(configSubDirs )
foreach(subDir IN LISTS configSubDirs)
    file(MAKE_DIRECTORY "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix/src/yaml_cpp-populate-stamp/${subDir}")
endforeach()
if(cfgdir)
  file(MAKE_DIRECTORY "/home/khanh.dao/Projects/SideProjects/Zatnett/build/_deps/yaml_cpp-subbuild/yaml_cpp-populate-prefix/src/yaml_cpp-populate-stamp${cfgdir}") # cfgdir has leading slash
endif()
