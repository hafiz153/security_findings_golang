// Sample vulnerable JavaScript for testing
function login() {
    var username = document.getElementById('username').value;
    var password = document.getElementById('password').value;
    
    // Vulnerable: XSS via innerHTML
    document.getElementById('welcome').innerHTML = "Welcome " + username;
    
    // Vulnerable: eval usage
    eval("console.log('User: ' + username)");
    
    // Vulnerable: hardcoded credentials
    if (password === "secret123") {
        console.log("Login successful");
    }
    
    // Vulnerable: using innerHTML with user input
    document.getElementById('output').innerHTML = userInput;
    
    // Vulnerable: document.write (legacy XSS)
    document.write("<h1>Welcome " + username + "</h1>");
}

// Vulnerable: insecure cookie
document.cookie = "sessionId=abc123";

// Vulnerable: localStorage with sensitive data
localStorage.setItem('userToken', 'eyJhbGciOiJIUzI1NiJ9');

// Vulnerable: POST without CSRF protection
function sendData() {
    fetch('/api/data', {
        method: 'POST',
        body: JSON.stringify({data: sensitiveInfo})
    });
}

// Vulnerable: setTimeout with string (like eval)
setTimeout("alert('Delayed message')", 1000);

// Vulnerable: onclick inline handler (if dynamically created)
element.setAttribute('onclick', 'doSomething()');

// Vulnerable: using outerHTML
element.outerHTML = "<div>" + userInput + "</div>";

// Vulnerable: jQuery html() method
$('#output').html(userInput);

// Vulnerable: another hardcoded credential
var apiKey = "sk_live_51abc123def456ghi789";
var adminPass = "admin123!@#";

// Vulnerable: document.write again
document.write(userData);

// Vulnerable: inserting untrusted data into href
linkElement.href = "javascript:" + userControlled;

// Vulnerable: creating script tag with dynamic content
var script = document.createElement('script');
script.innerHTML = untrustedCode;
