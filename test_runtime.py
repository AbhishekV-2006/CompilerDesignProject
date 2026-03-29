import parser
import interpreter

code = """
#include<bits/stdc++.h>
using namespace std;
void solve()
{
    int n,m;
    string a,b,c;
    cin>>n>>a>>m>>b>>c;
    for(int i=0;i<c.length();i++)
    {
        if(c[i]=='V') 
        {
            a=b[i]+a;
        }
        if(c[i]=='D')
        {
            a=a+b[i];
        }
    }
    cout<<a<<endl;
}
int main()
{
    int t;
    cin>>t;
    while(t--)
    {
        solve();
    }
}
"""

print("Compiling competitive programming code using custom backend...")
p = parser.Parser()
ast = p.parse(code)
print("AST Tree generated without SYNTAX ERRORS!")

# We will manually inject array of inputs to simulate user input correctly
simulated_inputs = ["1", "3", "ab", "2", "cd", "VD"]
class MockInput:
    def __init__(self, inputs):
        self.inputs = inputs
        self.idx = 0
    def __call__(self, prompt):
        val = self.inputs[self.idx]
        self.idx += 1
        return val

runner = interpreter.Interpreter(ast, input_func=MockInput(simulated_inputs))
runner.run()
