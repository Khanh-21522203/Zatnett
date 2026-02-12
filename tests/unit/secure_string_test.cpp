#include <gtest/gtest.h>
#include "common/secure_string.hpp"

using namespace zatnett;

// Test SecureBuffer construction
TEST(SecureBufferTest, Construction) {
    SecureBuffer buf(10);

    EXPECT_EQ(buf.size(), 10);
    EXPECT_FALSE(buf.empty());
}

// Test SecureBuffer with initial data
TEST(SecureBufferTest, ConstructionWithData) {
    uint8_t data[] = {1, 2, 3, 4, 5};
    SecureBuffer buf(data, 5);

    EXPECT_EQ(buf.size(), 5);
    EXPECT_EQ(buf[0], 1);
    EXPECT_EQ(buf[4], 5);
}

// Test SecureBuffer move semantics
TEST(SecureBufferTest, MoveSemantics) {
    SecureBuffer buf1(10);
    buf1[0] = 42;

    SecureBuffer buf2 = std::move(buf1);

    EXPECT_EQ(buf2.size(), 10);
    EXPECT_EQ(buf2[0], 42);
    EXPECT_EQ(buf1.size(), 0);  // Original should be empty
}

// Test SecureBuffer clear
TEST(SecureBufferTest, Clear) {
    SecureBuffer buf(10);
    for (size_t i = 0; i < buf.size(); ++i) {
        buf[i] = static_cast<uint8_t>(i);
    }

    buf.clear();

    EXPECT_TRUE(buf.empty());
    EXPECT_EQ(buf.size(), 0);
}

// Test SecureBuffer resize
TEST(SecureBufferTest, Resize) {
    SecureBuffer buf(5);
    buf.resize(10);

    EXPECT_EQ(buf.size(), 10);

    buf.resize(3);
    EXPECT_EQ(buf.size(), 3);
}

// Test SecureBuffer constant_time_equals
TEST(SecureBufferTest, ConstantTimeEquals) {
    uint8_t data1[] = {1, 2, 3, 4, 5};
    uint8_t data2[] = {1, 2, 3, 4, 5};
    uint8_t data3[] = {1, 2, 3, 4, 6};

    SecureBuffer buf1(data1, 5);
    SecureBuffer buf2(data2, 5);
    SecureBuffer buf3(data3, 5);

    EXPECT_TRUE(buf1.constant_time_equals(buf2));
    EXPECT_FALSE(buf1.constant_time_equals(buf3));
}

// Test SecureString construction
TEST(SecureStringTest, Construction) {
    SecureString str("hello");

    EXPECT_EQ(str.size(), 5);
    EXPECT_FALSE(str.empty());
    EXPECT_STREQ(str.c_str(), "hello");
}

// Test SecureString from std::string
TEST(SecureStringTest, ConstructionFromString) {
    std::string stdStr = "test string";
    SecureString str(stdStr);

    EXPECT_EQ(str.size(), 11);
    EXPECT_STREQ(str.c_str(), "test string");
}

// Test SecureString from string_view
TEST(SecureStringTest, ConstructionFromStringView) {
    std::string_view sv = "view test";
    SecureString str(sv);

    EXPECT_EQ(str.size(), 9);
    EXPECT_STREQ(str.c_str(), "view test");
}

// Test SecureString move semantics
TEST(SecureStringTest, MoveSemantics) {
    SecureString str1("test");
    SecureString str2 = std::move(str1);

    EXPECT_EQ(str2.size(), 4);
    EXPECT_STREQ(str2.c_str(), "test");
    EXPECT_EQ(str1.size(), 0);
}

// Test SecureString clear
TEST(SecureStringTest, Clear) {
    SecureString str("test");
    str.clear();

    EXPECT_TRUE(str.empty());
    EXPECT_EQ(str.size(), 0);
}

// Test SecureString constant_time_equals
TEST(SecureStringTest, ConstantTimeEquals) {
    SecureString str1("password");
    SecureString str2("password");
    SecureString str3("Password");  // Different case

    EXPECT_TRUE(str1.constant_time_equals(str2));
    EXPECT_FALSE(str1.constant_time_equals(str3));
}

// Test SecureString constant_time_equals with C string
TEST(SecureStringTest, ConstantTimeEqualsCString) {
    SecureString str("secret");

    EXPECT_TRUE(str.constant_time_equals("secret"));
    EXPECT_FALSE(str.constant_time_equals("Secret"));
    EXPECT_FALSE(str.constant_time_equals("secre"));
}

// Test SecureString operator[]
TEST(SecureStringTest, Indexing) {
    SecureString str("hello");

    EXPECT_EQ(str[0], 'h');
    EXPECT_EQ(str[1], 'e');
    EXPECT_EQ(str[4], 'o');
}

// Test empty SecureString
TEST(SecureStringTest, EmptyString) {
    SecureString str("");

    EXPECT_TRUE(str.empty());
    EXPECT_EQ(str.size(), 0);
    EXPECT_STREQ(str.c_str(), "");
}

// Test SecureString with special characters
TEST(SecureStringTest, SpecialCharacters) {
    SecureString str("pass\tword\n123");

    EXPECT_EQ(str.size(), 13);
    EXPECT_EQ(str[4], '\t');
    EXPECT_EQ(str[9], '\n');
}

// Test SecureBuffer append
TEST(SecureBufferTest, Append) {
    SecureBuffer buf(3);
    buf[0] = 1;
    buf[1] = 2;
    buf[2] = 3;

    uint8_t data[] = {4, 5};
    buf.append(data, 2);

    EXPECT_EQ(buf.size(), 5);
    EXPECT_EQ(buf[3], 4);
    EXPECT_EQ(buf[4], 5);
}
