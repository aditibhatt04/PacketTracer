#include <fstream>

int main() {
    std::ofstream file("output_test.txt");
    file << "Hello World\n";
    file.close();
    return 0;
}
